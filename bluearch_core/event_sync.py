"""Core-owned event sync polling for EventBridge/SQS resource events."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError
from sqlalchemy.orm import Session

from .database import AssumeRoleConfiguration, EventSyncConfiguration, Resource, get_session

DEFAULT_BATCH_SIZE = 10
DEFAULT_WAIT_TIME_SECONDS = 0
DEFAULT_VISIBILITY_TIMEOUT = 60
ARN_RE = re.compile(r"arn:aws[a-zA-Z-]*:[^\s\"']+")

CREATE_EVENTS = {
    "AllocateAddress": "AWS::EC2::EIP",
    "CreateBucket": "AWS::S3::Bucket",
    "CreateCacheCluster": "AWS::ElastiCache::CacheCluster",
    "CreateDBCluster": "AWS::RDS::DBCluster",
    "CreateDBInstance": "AWS::RDS::DBInstance",
    "CreateFunction20150331": "AWS::Lambda::Function",
    "CreateLoadBalancer": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "CreateQueue": "AWS::SQS::Queue",
    "CreateSnapshot": "AWS::EC2::Snapshot",
    "CreateTable": "AWS::DynamoDB::Table",
    "CreateTargetGroup": "AWS::ElasticLoadBalancingV2::TargetGroup",
    "CreateTopic": "AWS::SNS::Topic",
    "CreateVolume": "AWS::EC2::Volume",
    "PutMetricAlarm": "AWS::CloudWatch::Alarm",
    "RegisterImage": "AWS::EC2::Image",
    "RegisterTaskDefinition": "AWS::ECS::TaskDefinition",
    "RunInstances": "AWS::EC2::Instance",
}

DELETE_EVENTS = {
    "DeleteAlarms",
    "DeleteBucket",
    "DeleteCacheCluster",
    "DeleteDBCluster",
    "DeleteDBInstance",
    "DeleteFunction20150331",
    "DeleteLoadBalancer",
    "DeleteQueue",
    "DeleteSnapshot",
    "DeleteTable",
    "DeleteTargetGroup",
    "DeleteTopic",
    "DeleteVolume",
    "DeregisterImage",
    "DeregisterTaskDefinition",
    "ReleaseAddress",
    "TerminateInstances",
}

TAG_EVENTS = {
    "AddTagsToResource",
    "CreateTags",
    "TagResource",
    "TagResources",
    "TagQueue",
    "TagRole",
    "TagPolicy",
}

UNTAG_EVENTS = {
    "DeleteTags",
    "RemoveTagsFromResource",
    "UntagResource",
    "UntagResources",
    "UntagQueue",
    "UntagRole",
    "UntagPolicy",
}


def poll_event_queues(
    *,
    max_messages: int = DEFAULT_BATCH_SIZE,
    wait_time_seconds: int = DEFAULT_WAIT_TIME_SECONDS,
    visibility_timeout: int = DEFAULT_VISIBILITY_TIMEOUT,
) -> dict[str, Any]:
    """Poll every active event queue once and apply events to the core DB."""
    batch_size = max(1, min(max_messages, 10))
    result: dict[str, Any] = {
        "queues_polled": 0,
        "messages_processed": 0,
        "events_applied": 0,
        "errors": [],
    }
    aws_session = boto3.Session()
    with get_session() as db:
        queues = (
            db.query(EventSyncConfiguration)
            .filter(EventSyncConfiguration.sync_status == "active")
            .order_by(EventSyncConfiguration.account_id, EventSyncConfiguration.region)
            .all()
        )
        for queue in queues:
            result["queues_polled"] += 1
            try:
                queue_result = _poll_queue(
                    db,
                    aws_session,
                    queue,
                    max_messages=batch_size,
                    wait_time_seconds=wait_time_seconds,
                    visibility_timeout=visibility_timeout,
                )
                result["messages_processed"] += queue_result["messages_processed"]
                result["events_applied"] += queue_result["events_applied"]
            except Exception as exc:
                message = str(exc)
                queue.error_message = message[:2000]
                queue.updated_at = _utcnow()
                result["errors"].append(
                    {
                        "account_id": queue.account_id,
                        "region": queue.region,
                        "error": message,
                    }
                )
    return result


def _poll_queue(
    db: Session,
    aws_session: boto3.Session,
    queue: EventSyncConfiguration,
    *,
    max_messages: int,
    wait_time_seconds: int,
    visibility_timeout: int,
) -> dict[str, int]:
    sqs = aws_session.client("sqs", region_name=queue.region)
    try:
        response = _receive_messages(
            sqs,
            queue.queue_url,
            max_messages=max_messages,
            wait_time_seconds=wait_time_seconds,
            visibility_timeout=visibility_timeout,
        )
    except ClientError as exc:
        if _is_access_denied(exc):
            sqs = _assumed_sqs_client(db, queue)
            response = _receive_messages(
                sqs,
                queue.queue_url,
                max_messages=max_messages,
                wait_time_seconds=wait_time_seconds,
                visibility_timeout=visibility_timeout,
            )
        else:
            raise

    messages = response.get("Messages", [])
    processed = 0
    applied = 0
    for message in messages:
        event = _event_from_message(message)
        if event:
            applied += _apply_event(db, event)
        sqs.delete_message(QueueUrl=queue.queue_url, ReceiptHandle=message["ReceiptHandle"])
        processed += 1

    now = _utcnow()
    queue.last_polled_at = now
    if applied:
        queue.last_event_at = now
    queue.messages_processed = (queue.messages_processed or 0) + processed
    queue.events_today = _events_today_value(queue, now) + processed
    queue.events_today_reset_at = queue.events_today_reset_at or now
    if queue.events_today_reset_at and queue.events_today_reset_at.date() < now.date():
        queue.events_today = processed
        queue.events_today_reset_at = now
    queue.error_message = None
    queue.updated_at = now
    return {"messages_processed": processed, "events_applied": applied}


def _receive_messages(
    sqs,
    queue_url: str,
    *,
    max_messages: int,
    wait_time_seconds: int,
    visibility_timeout: int,
) -> dict[str, Any]:
    return sqs.receive_message(
        QueueUrl=queue_url,
        MaxNumberOfMessages=max_messages,
        WaitTimeSeconds=wait_time_seconds,
        VisibilityTimeout=visibility_timeout,
    )


def _assumed_sqs_client(db: Session, queue: EventSyncConfiguration):
    cfg = (
        db.query(AssumeRoleConfiguration)
        .filter(
            AssumeRoleConfiguration.account_id == queue.account_id,
            AssumeRoleConfiguration.enabled.is_(True),
        )
        .order_by(AssumeRoleConfiguration.is_active.desc())
        .first()
    )
    role_arn = cfg.role_arn if cfg else f"arn:aws:iam::{queue.account_id}:role/BlueArchRole"
    assume_args = {"RoleArn": role_arn, "RoleSessionName": "BlueArchCoreEventSyncPoller"}
    if cfg and cfg.external_id:
        assume_args["ExternalId"] = cfg.external_id
    creds = boto3.client("sts").assume_role(**assume_args)["Credentials"]
    assumed = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )
    return assumed.client("sqs", region_name=queue.region)


def _event_from_message(message: dict[str, Any]) -> dict[str, Any] | None:
    body = message.get("Body", "")
    if isinstance(body, str):
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return None
    elif isinstance(body, dict):
        payload = body
    else:
        return None
    return _normalize_event(payload)


def _normalize_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    if payload.get("action") and payload.get("resource_arn"):
        resource_arn = payload["resource_arn"]
        resource_type = payload.get("resource_type") or _infer_resource_type(resource_arn, payload.get("service_name", ""), "")
        return {
            "action": payload["action"],
            "resource_arns": [resource_arn] + list(payload.get("extra_arns") or []),
            "resource_type": resource_type,
            "service_name": payload.get("service_name") or _service_from_arn(resource_arn),
            "event_name": payload.get("event_name") or "",
            "region": payload.get("region") or _region_from_arn(resource_arn),
            "account_id": payload.get("account_id") or _account_from_arn(resource_arn),
            "principal": payload.get("principal"),
            "event_time": payload.get("event_time"),
            "tags": payload.get("tags") or {},
            "metadata": payload.get("metadata") or {},
        }

    detail = payload.get("detail") or {}
    if not detail or detail.get("errorCode"):
        return None

    event_name = detail.get("eventName") or ""
    action = _action_for_event(event_name)
    if not action:
        return None

    service_name = _service_name(payload, detail)
    region = detail.get("awsRegion") or _region_from_payload(payload)
    account_id = detail.get("recipientAccountId") or detail.get("accountId") or payload.get("account") or ""
    arns = _extract_resource_arns(payload, detail, service_name, region, account_id)
    if not arns:
        return None
    resource_type = _infer_resource_type(arns[0], service_name, event_name)
    return {
        "action": action,
        "resource_arns": arns,
        "resource_type": resource_type,
        "service_name": service_name,
        "event_name": event_name,
        "region": region,
        "account_id": account_id,
        "principal": ((detail.get("userIdentity") or {}).get("arn")),
        "event_time": detail.get("eventTime") or payload.get("time"),
        "tags": _extract_tags(detail),
        "metadata": _extract_metadata(resource_type, detail),
    }


def _action_for_event(event_name: str) -> str | None:
    if event_name in CREATE_EVENTS:
        return "create"
    if event_name in DELETE_EVENTS:
        return "delete"
    if event_name in TAG_EVENTS:
        return "tag"
    if event_name in UNTAG_EVENTS:
        return "untag"
    return None


def _apply_event(db: Session, event: dict[str, Any]) -> int:
    applied = 0
    for arn in event["resource_arns"]:
        if event["action"] == "create":
            _handle_create(db, arn, event)
            applied += 1
        elif event["action"] == "delete":
            applied += _handle_delete(db, arn, event)
        elif event["action"] == "tag":
            applied += _handle_tag(db, arn, event)
        elif event["action"] == "untag":
            applied += _handle_untag(db, arn, event)
    return applied


def _handle_create(db: Session, arn: str, event: dict[str, Any]) -> None:
    now = _utcnow()
    resource = db.query(Resource).filter_by(resource_arn=arn).first()
    metadata = _event_metadata(event)
    if event.get("metadata"):
        metadata.update(event["metadata"])
    if resource:
        resource.lifecycle_state = "active"
        resource.last_scanned_at = now
        resource.metadata_json = _merge_dict(resource.metadata_json, metadata)
        if event.get("tags"):
            resource.current_tags = _merge_dict(resource.current_tags, event["tags"])
        return
    db.add(
        Resource(
            resource_arn=arn,
            resource_type=_infer_resource_type(arn, event["service_name"], event["event_name"]),
            service_name=event["service_name"],
            region=event["region"] or _region_from_arn(arn),
            account_id=event["account_id"] or _account_from_arn(arn),
            resource_id=_resource_id_from_arn(arn),
            created_by=event.get("principal"),
            discovered_at=now,
            last_scanned_at=now,
            lifecycle_state="active",
            current_tags=event.get("tags") or {},
            metadata_json=metadata,
        )
    )


def _handle_delete(db: Session, arn: str, event: dict[str, Any]) -> int:
    resource = db.query(Resource).filter_by(resource_arn=arn).first()
    if not resource:
        return 0
    resource.lifecycle_state = "deleted"
    resource.last_scanned_at = _utcnow()
    resource.metadata_json = _merge_dict(resource.metadata_json, _event_metadata(event))
    return 1


def _handle_tag(db: Session, arn: str, event: dict[str, Any]) -> int:
    if not event.get("tags"):
        return 0
    resource = db.query(Resource).filter_by(resource_arn=arn).first()
    if not resource:
        return 0
    resource.current_tags = _merge_dict(resource.current_tags, event["tags"])
    resource.last_scanned_at = _utcnow()
    resource.metadata_json = _merge_dict(resource.metadata_json, _event_metadata(event))
    return 1


def _handle_untag(db: Session, arn: str, event: dict[str, Any]) -> int:
    tags = event.get("tags") or {}
    if not tags:
        return 0
    resource = db.query(Resource).filter_by(resource_arn=arn).first()
    if not resource:
        return 0
    current = _safe_dict(resource.current_tags)
    for key in tags:
        current.pop(key, None)
    resource.current_tags = current
    resource.last_scanned_at = _utcnow()
    resource.metadata_json = _merge_dict(resource.metadata_json, _event_metadata(event))
    return 1


def _extract_resource_arns(
    payload: dict[str, Any],
    detail: dict[str, Any],
    service_name: str,
    region: str,
    account_id: str,
) -> list[str]:
    found: list[str] = []
    for value in payload.get("resources") or []:
        if isinstance(value, str) and value.startswith("arn:"):
            found.append(value)
    for value in detail.get("resources") or []:
        if isinstance(value, dict):
            arn = value.get("ARN") or value.get("arn")
            if arn:
                found.append(arn)
        elif isinstance(value, str) and value.startswith("arn:"):
            found.append(value)
    if found:
        return _unique(found)

    ids = _extract_resource_ids(detail)
    arns = [_arn_from_resource_id(service_name, resource_id, region, account_id) for resource_id in ids]
    if arns:
        return _unique([arn for arn in arns if arn])

    return _unique(ARN_RE.findall(json.dumps(detail, default=str)))


def _extract_resource_ids(detail: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    req = detail.get("requestParameters") or {}
    resp = detail.get("responseElements") or {}

    ids.extend(_items_values(req, "resourcesSet", "resourceId"))
    ids.extend(_items_values(resp, "instancesSet", "instanceId"))
    for key in (
        "allocationId",
        "bucketName",
        "cacheClusterId",
        "dBClusterIdentifier",
        "dBInstanceIdentifier",
        "functionName",
        "imageId",
        "loadBalancerArn",
        "loadBalancerName",
        "queueName",
        "queueUrl",
        "snapshotId",
        "tableName",
        "targetGroupArn",
        "targetGroupName",
        "topicArn",
        "topicName",
        "volumeId",
    ):
        for source in (req, resp):
            value = source.get(key)
            if value:
                ids.append(str(value))

    table_description = (resp.get("tableDescription") or {})
    if table_description.get("tableArn"):
        ids.append(table_description["tableArn"])
    if table_description.get("tableName"):
        ids.append(table_description["tableName"])
    return _unique(ids)


def _items_values(container: dict[str, Any], collection_key: str, item_key: str) -> list[str]:
    collection = container.get(collection_key) or {}
    items = collection.get("items") or []
    return [str(item[item_key]) for item in items if isinstance(item, dict) and item.get(item_key)]


def _extract_tags(detail: dict[str, Any]) -> dict[str, Any]:
    req = detail.get("requestParameters") or {}
    tags: dict[str, Any] = {}

    def add_pair(item: Any) -> None:
        if not isinstance(item, dict):
            return
        key = item.get("key") or item.get("Key") or item.get("tagKey")
        if not key:
            return
        value = item.get("value")
        if value is None:
            value = item.get("Value")
        tags[str(key)] = "" if value is None else value

    for collection_key in ("tagSet", "tags", "TagSet"):
        collection = req.get(collection_key)
        if isinstance(collection, dict):
            if "items" in collection:
                for item in collection.get("items") or []:
                    add_pair(item)
            else:
                for key, value in collection.items():
                    tags[str(key)] = value
        elif isinstance(collection, list):
            for item in collection:
                add_pair(item)

    tag_spec = req.get("tagSpecificationSet") or {}
    for spec in tag_spec.get("items") or []:
        tag_set = (spec or {}).get("tags") or {}
        for item in tag_set.get("items") or []:
            add_pair(item)
    return tags


def _extract_metadata(resource_type: str, detail: dict[str, Any]) -> dict[str, Any]:
    req = detail.get("requestParameters") or {}
    resp = detail.get("responseElements") or {}
    if resource_type == "AWS::EC2::Instance":
        items = ((resp.get("instancesSet") or {}).get("items") or [])
        item = items[0] if items else {}
        return _compact(
            {
                "instance_type": item.get("instanceType") or req.get("instanceType"),
                "state": ((item.get("instanceState") or {}).get("name")),
                "image_id": item.get("imageId") or req.get("imageId"),
                "vpc_id": item.get("vpcId"),
                "subnet_id": item.get("subnetId") or req.get("subnetId"),
            }
        )
    if resource_type == "AWS::EC2::Volume":
        return _compact(
            {
                "availability_zone": resp.get("availabilityZone") or req.get("availabilityZone"),
                "encrypted": resp.get("encrypted") if "encrypted" in resp else req.get("encrypted"),
                "size_gb": resp.get("size") or req.get("size"),
                "volume_type": resp.get("volumeType") or req.get("volumeType"),
            }
        )
    if resource_type == "AWS::SQS::Queue":
        return _compact({"queue_url": resp.get("queueUrl") or req.get("queueUrl")})
    return {}


def _arn_from_resource_id(service_name: str, resource_id: str, region: str, account_id: str) -> str:
    if resource_id.startswith("arn:"):
        return resource_id
    if resource_id.startswith("http://") or resource_id.startswith("https://"):
        queue_name = resource_id.rstrip("/").split("/")[-1]
        return f"arn:aws:sqs:{region}:{account_id}:{queue_name}"
    if service_name == "ec2":
        ec2_types = {
            "ami-": "image",
            "eipalloc-": "eip-allocation",
            "i-": "instance",
            "sg-": "security-group",
            "snap-": "snapshot",
            "vol-": "volume",
        }
        for prefix, arn_type in ec2_types.items():
            if resource_id.startswith(prefix):
                return f"arn:aws:ec2:{region}:{account_id}:{arn_type}/{resource_id}"
    if service_name == "s3":
        return f"arn:aws:s3:::{resource_id}"
    if service_name == "lambda":
        return f"arn:aws:lambda:{region}:{account_id}:function:{resource_id}"
    if service_name == "sqs":
        return f"arn:aws:sqs:{region}:{account_id}:{resource_id}"
    if service_name == "sns":
        return f"arn:aws:sns:{region}:{account_id}:{resource_id}"
    if service_name == "dynamodb":
        return f"arn:aws:dynamodb:{region}:{account_id}:table/{resource_id}"
    if service_name == "cloudwatch":
        return f"arn:aws:cloudwatch:{region}:{account_id}:alarm:{resource_id}"
    return f"arn:aws:{service_name}:{region}:{account_id}:{resource_id}"


def _infer_resource_type(arn: str, service_name: str, event_name: str) -> str:
    if event_name in CREATE_EVENTS:
        return CREATE_EVENTS[event_name]
    resource = _arn_resource_part(arn)
    service = _service_from_arn(arn) or service_name
    if service == "ec2":
        for prefix, resource_type in {
            "eip-allocation/": "AWS::EC2::EIP",
            "image/": "AWS::EC2::Image",
            "instance/": "AWS::EC2::Instance",
            "security-group/": "AWS::EC2::SecurityGroup",
            "snapshot/": "AWS::EC2::Snapshot",
            "volume/": "AWS::EC2::Volume",
        }.items():
            if resource.startswith(prefix):
                return resource_type
    if service == "s3":
        return "AWS::S3::Bucket"
    if service == "lambda":
        return "AWS::Lambda::Function"
    if service == "rds":
        if resource.startswith("cluster:"):
            return "AWS::RDS::DBCluster"
        return "AWS::RDS::DBInstance"
    if service == "dynamodb":
        return "AWS::DynamoDB::Table"
    if service == "ecs":
        if resource.startswith("task-definition/"):
            return "AWS::ECS::TaskDefinition"
        if resource.startswith("service/"):
            return "AWS::ECS::Service"
        return "AWS::ECS::Cluster"
    if service == "elasticloadbalancing":
        if resource.startswith("targetgroup/"):
            return "AWS::ElasticLoadBalancingV2::TargetGroup"
        return "AWS::ElasticLoadBalancingV2::LoadBalancer"
    if service == "sqs":
        return "AWS::SQS::Queue"
    if service == "sns":
        return "AWS::SNS::Topic"
    if service == "cloudwatch":
        return "AWS::CloudWatch::Alarm"
    return CREATE_EVENTS.get(event_name) or f"AWS::{service.upper()}::Resource"


def _service_name(payload: dict[str, Any], detail: dict[str, Any]) -> str:
    source = payload.get("source") or detail.get("eventSource") or ""
    service = source.replace("aws.", "").replace(".amazonaws.com", "")
    if service == "monitoring":
        return "cloudwatch"
    return service


def _region_from_payload(payload: dict[str, Any]) -> str:
    return payload.get("region") or payload.get("awsRegion") or ""


def _service_from_arn(arn: str) -> str:
    parts = arn.split(":", 5)
    return parts[2] if len(parts) > 2 else ""


def _region_from_arn(arn: str) -> str:
    parts = arn.split(":", 5)
    return parts[3] if len(parts) > 3 else ""


def _account_from_arn(arn: str) -> str:
    parts = arn.split(":", 5)
    return parts[4] if len(parts) > 4 else ""


def _arn_resource_part(arn: str) -> str:
    parts = arn.split(":", 5)
    return parts[5] if len(parts) > 5 else arn


def _resource_id_from_arn(arn: str) -> str:
    resource = _arn_resource_part(arn)
    for sep in ("/", ":"):
        if sep in resource:
            return resource.rsplit(sep, 1)[-1]
    return resource


def _event_metadata(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "last_event": {
            "action": event["action"],
            "event_name": event.get("event_name"),
            "event_time": event.get("event_time"),
            "principal": event.get("principal"),
        }
    }


def _merge_dict(existing: Any, updates: dict[str, Any]) -> dict[str, Any]:
    merged = _safe_dict(existing)
    merged.update(updates)
    return merged


def _safe_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {}
    return {}


def _events_today_value(queue: EventSyncConfiguration, now: datetime) -> int:
    if queue.events_today_reset_at and queue.events_today_reset_at.date() < now.date():
        return 0
    return queue.events_today or 0


def _compact(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if value is not None}


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _is_access_denied(exc: ClientError) -> bool:
    code = exc.response.get("Error", {}).get("Code", "")
    return code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)
