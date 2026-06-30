"""Core-owned AWS inventory collection.

The collector intentionally writes only the shared ``resources`` table. Product
apps remain responsible for product-specific analysis, but the AWS inventory
source of truth lives in core.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .database import Resource, get_session

DEFAULT_REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2"]
GLOBAL_REGION = "global"

DEFAULT_SERVICES = [
    "ec2",
    "s3",
    "lambda",
    "rds",
    "dynamodb",
    "ecs",
    "elb",
    "sns",
    "sqs",
    "cloudwatch",
    "eks",
    "elasticache",
    "iam",
    "cloudfront",
    "cloudtrail",
    "config",
    "acm",
    "kms",
    "guardduty",
    "securityhub",
    "route53",
    "efs",
    "redshift",
]


@dataclass
class ResourceRecord:
    resource_arn: str
    resource_type: str
    service_name: str
    region: str
    account_id: str
    resource_id: str
    current_tags: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime | None = None


@dataclass
class CollectionResult:
    services: list[str]
    regions: list[str]
    resources_found: int = 0
    resources_written: int = 0
    errors: list[dict[str, str]] = field(default_factory=list)


def run_inventory_scan(
    services: list[str] | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
    progress_callback: Callable[[int, str, dict[str, Any] | None], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> CollectionResult:
    """Collect AWS resources and upsert them into the core database."""
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    account_id = _current_account_id(session)
    selected_services = _normalize_services(services)
    selected_regions = _normalize_regions(session, regions)
    result = CollectionResult(services=selected_services, regions=selected_regions)

    total_steps = max(1, len(selected_services))
    for index, service in enumerate(selected_services, start=1):
        _raise_if_cancelled(cancel_check)
        progress = max(1, min(95, int((index - 1) / total_steps * 95)))
        _progress(progress_callback, progress, f"Collecting {service} resources", {"service": service})
        try:
            records = list(_collect_service(session, account_id, service, selected_regions))
            result.resources_found += len(records)
            result.resources_written += _upsert_resources(records)
        except Exception as exc:  # noqa: BLE001 - collection must continue service-by-service.
            result.errors.append({"service": service, "error": str(exc)})
    _progress(
        progress_callback,
        100,
        "Inventory scan complete",
        {
            "resources_found": result.resources_found,
            "resources_written": result.resources_written,
            "errors": len(result.errors),
        },
    )
    return result


def _current_account_id(session: boto3.Session) -> str:
    try:
        return session.client("sts").get_caller_identity()["Account"]
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Unable to resolve AWS account identity: {exc}") from exc


def _normalize_services(services: list[str] | None) -> list[str]:
    if not services:
        return list(DEFAULT_SERVICES)
    requested = [service.strip().lower() for service in services if service and service.strip()]
    if requested == ["all"]:
        return list(DEFAULT_SERVICES)
    known = set(DEFAULT_SERVICES)
    return [service for service in requested if service in known]


def _normalize_regions(session: boto3.Session, regions: list[str] | None) -> list[str]:
    if regions and regions != ["all"]:
        return [region for region in regions if region]
    try:
        ec2 = session.client("ec2", region_name="us-east-1")
        response = ec2.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )
        discovered = [row["RegionName"] for row in response.get("Regions", [])]
        return discovered or list(DEFAULT_REGIONS)
    except Exception:
        return list(DEFAULT_REGIONS)


def _collect_service(
    session: boto3.Session,
    account_id: str,
    service: str,
    regions: list[str],
) -> Iterable[ResourceRecord]:
    global_collectors: dict[str, Callable[[boto3.Session, str], Iterable[ResourceRecord]]] = {
        "s3": _collect_s3,
        "iam": _collect_iam,
        "cloudfront": _collect_cloudfront,
        "route53": _collect_route53,
    }
    regional_collectors: dict[str, Callable[[boto3.Session, str, str], Iterable[ResourceRecord]]] = {
        "ec2": _collect_ec2,
        "lambda": _collect_lambda,
        "rds": _collect_rds,
        "dynamodb": _collect_dynamodb,
        "ecs": _collect_ecs,
        "elb": _collect_elb,
        "sns": _collect_sns,
        "sqs": _collect_sqs,
        "cloudwatch": _collect_cloudwatch,
        "eks": _collect_eks,
        "elasticache": _collect_elasticache,
        "cloudtrail": _collect_cloudtrail,
        "config": _collect_config,
        "acm": _collect_acm,
        "kms": _collect_kms,
        "guardduty": _collect_guardduty,
        "securityhub": _collect_securityhub,
        "efs": _collect_efs,
        "redshift": _collect_redshift,
    }
    if service in global_collectors:
        yield from global_collectors[service](session, account_id)
        return
    collector = regional_collectors.get(service)
    if not collector:
        return
    for region in regions:
        try:
            yield from collector(session, account_id, region)
        except Exception:
            continue


def _upsert_resources(records: Iterable[ResourceRecord]) -> int:
    now = datetime.now(timezone.utc)
    written = 0
    with get_session() as session:
        for record in records:
            if not record.resource_arn:
                continue
            row = session.query(Resource).filter(Resource.resource_arn == record.resource_arn).first()
            if not row:
                row = Resource(resource_arn=record.resource_arn)
                session.add(row)
            row.resource_type = record.resource_type
            row.service_name = record.service_name
            row.region = record.region
            row.account_id = record.account_id
            row.resource_id = record.resource_id
            row.current_tags = _json_safe(record.current_tags or {})
            row.metadata_json = _json_safe(record.metadata or {})
            row.created_at = record.created_at
            row.discovered_at = row.discovered_at or now
            row.last_scanned_at = now
            written += 1
    return written


def _progress(callback, progress: int, message: str, data: dict[str, Any] | None = None) -> None:
    if callback:
        callback(progress, message, data)


def _raise_if_cancelled(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise RuntimeError("Scan cancelled")


def _client(session: boto3.Session, service: str, region: str | None = None):
    return session.client(service, region_name=region)


def _pages(client, operation: str, result_key: str, **kwargs) -> Iterable[dict[str, Any]]:
    try:
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            yield from _get_path(page, result_key) or []
    except Exception:
        response = getattr(client, operation)(**kwargs)
        yield from _get_path(response, result_key) or []


def _get_path(value: dict[str, Any], path: str):
    current: Any = value
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _json_safe(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


def _safe_call(fn: Callable[..., Any], *args, default=None, **kwargs):
    try:
        return fn(*args, **kwargs)
    except (BotoCoreError, ClientError, KeyError, TypeError):
        return default


def _tags_from_list(tags: list[dict[str, Any]] | None, key_name: str = "Key", value_name: str = "Value") -> dict[str, str]:
    result: dict[str, str] = {}
    for tag in tags or []:
        key = tag.get(key_name)
        if key is not None:
            result[str(key)] = str(tag.get(value_name, ""))
    return result


def _meta(value: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    return {key: value.get(key) for key in keys if key in value}


def _collect_ec2(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "ec2", region)
    for reservation in _pages(client, "describe_instances", "Reservations"):
        for item in reservation.get("Instances", []):
            instance_id = item["InstanceId"]
            yield ResourceRecord(
                resource_arn=f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}",
                resource_type="AWS::EC2::Instance",
                service_name="ec2",
                region=region,
                account_id=account_id,
                resource_id=instance_id,
                current_tags=_tags_from_list(item.get("Tags")),
                metadata=_meta(item, ["InstanceType", "State", "LaunchTime", "VpcId", "SubnetId", "ImageId"]),
                created_at=item.get("LaunchTime"),
            )
    for item in _pages(client, "describe_volumes", "Volumes"):
        volume_id = item["VolumeId"]
        yield ResourceRecord(
            resource_arn=f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}",
            resource_type="AWS::EC2::Volume",
            service_name="ec2",
            region=region,
            account_id=account_id,
            resource_id=volume_id,
            current_tags=_tags_from_list(item.get("Tags")),
            metadata=_meta(item, ["Size", "VolumeType", "State", "Encrypted", "Iops", "Throughput", "AvailabilityZone"]),
            created_at=item.get("CreateTime"),
        )
    for item in _pages(client, "describe_security_groups", "SecurityGroups"):
        group_id = item["GroupId"]
        yield ResourceRecord(
            resource_arn=f"arn:aws:ec2:{region}:{account_id}:security-group/{group_id}",
            resource_type="AWS::EC2::SecurityGroup",
            service_name="ec2",
            region=region,
            account_id=account_id,
            resource_id=group_id,
            current_tags=_tags_from_list(item.get("Tags")),
            metadata=_meta(item, ["GroupName", "Description", "VpcId", "IpPermissions", "IpPermissionsEgress"]),
        )


def _collect_s3(session: boto3.Session, account_id: str) -> Iterable[ResourceRecord]:
    client = _client(session, "s3", "us-east-1")
    response = _safe_call(client.list_buckets, default={}) or {}
    for item in response.get("Buckets", []):
        name = item["Name"]
        location = _safe_call(client.get_bucket_location, Bucket=name, default={}) or {}
        region = location.get("LocationConstraint") or "us-east-1"
        tag_response = _safe_call(client.get_bucket_tagging, Bucket=name, default={}) or {}
        yield ResourceRecord(
            resource_arn=f"arn:aws:s3:::{name}",
            resource_type="AWS::S3::Bucket",
            service_name="s3",
            region=region,
            account_id=account_id,
            resource_id=name,
            current_tags=_tags_from_list(tag_response.get("TagSet")),
            metadata={"creation_date": item.get("CreationDate")},
            created_at=item.get("CreationDate"),
        )


def _collect_lambda(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "lambda", region)
    for item in _pages(client, "list_functions", "Functions"):
        arn = item["FunctionArn"]
        tags = _safe_call(client.list_tags, Resource=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::Lambda::Function",
            service_name="lambda",
            region=region,
            account_id=account_id,
            resource_id=item["FunctionName"],
            current_tags=tags.get("Tags") or {},
            metadata=_meta(item, ["Runtime", "Handler", "MemorySize", "Timeout", "State", "PackageType", "LastModified"]),
        )


def _collect_rds(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "rds", region)
    for item in _pages(client, "describe_db_instances", "DBInstances"):
        arn = item["DBInstanceArn"]
        tag_response = _safe_call(client.list_tags_for_resource, ResourceName=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::RDS::DBInstance",
            service_name="rds",
            region=region,
            account_id=account_id,
            resource_id=item["DBInstanceIdentifier"],
            current_tags=_tags_from_list(tag_response.get("TagList")),
            metadata=_meta(item, ["Engine", "DBInstanceClass", "DBInstanceStatus", "MultiAZ", "StorageEncrypted"]),
            created_at=item.get("InstanceCreateTime"),
        )
    for item in _pages(client, "describe_db_clusters", "DBClusters"):
        arn = item["DBClusterArn"]
        tag_response = _safe_call(client.list_tags_for_resource, ResourceName=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::RDS::DBCluster",
            service_name="rds",
            region=region,
            account_id=account_id,
            resource_id=item["DBClusterIdentifier"],
            current_tags=_tags_from_list(tag_response.get("TagList")),
            metadata=_meta(item, ["Engine", "Status", "MultiAZ", "StorageEncrypted", "BackupRetentionPeriod"]),
            created_at=item.get("ClusterCreateTime"),
        )


def _collect_dynamodb(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "dynamodb", region)
    for table_name in _pages(client, "list_tables", "TableNames"):
        table = (_safe_call(client.describe_table, TableName=table_name, default={}) or {}).get("Table", {})
        arn = table.get("TableArn") or f"arn:aws:dynamodb:{region}:{account_id}:table/{table_name}"
        tags = _safe_call(client.list_tags_of_resource, ResourceArn=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::DynamoDB::Table",
            service_name="dynamodb",
            region=region,
            account_id=account_id,
            resource_id=table_name,
            current_tags=_tags_from_list(tags.get("Tags")),
            metadata=_meta(table, ["TableStatus", "BillingModeSummary", "SSEDescription", "StreamSpecification", "ItemCount"]),
            created_at=table.get("CreationDateTime"),
        )


def _collect_ecs(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "ecs", region)
    for arn in _pages(client, "list_clusters", "clusterArns"):
        details = _safe_call(client.describe_clusters, clusters=[arn], include=["TAGS"], default={}) or {}
        cluster = (details.get("clusters") or [{}])[0]
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::ECS::Cluster",
            service_name="ecs",
            region=region,
            account_id=account_id,
            resource_id=arn.rsplit("/", 1)[-1],
            current_tags=_tags_from_list(cluster.get("tags")),
            metadata=_meta(cluster, ["status", "runningTasksCount", "pendingTasksCount", "activeServicesCount"]),
        )


def _collect_elb(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    elbv2 = _client(session, "elbv2", region)
    for item in _pages(elbv2, "describe_load_balancers", "LoadBalancers"):
        arn = item["LoadBalancerArn"]
        tags = _safe_call(elbv2.describe_tags, ResourceArns=[arn], default={}) or {}
        tag_descriptions = tags.get("TagDescriptions") or [{}]
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::ElasticLoadBalancingV2::LoadBalancer",
            service_name="elb",
            region=region,
            account_id=account_id,
            resource_id=item["LoadBalancerName"],
            current_tags=_tags_from_list(tag_descriptions[0].get("Tags")),
            metadata=_meta(item, ["Type", "Scheme", "State", "VpcId", "AvailabilityZones"]),
            created_at=item.get("CreatedTime"),
        )
    elb = _client(session, "elb", region)
    for item in _pages(elb, "describe_load_balancers", "LoadBalancerDescriptions"):
        name = item["LoadBalancerName"]
        tags = _safe_call(elb.describe_tags, LoadBalancerNames=[name], default={}) or {}
        tag_descriptions = tags.get("TagDescriptions") or [{}]
        yield ResourceRecord(
            resource_arn=f"arn:aws:elasticloadbalancing:{region}:{account_id}:loadbalancer/{name}",
            resource_type="AWS::ElasticLoadBalancing::LoadBalancer",
            service_name="elb",
            region=region,
            account_id=account_id,
            resource_id=name,
            current_tags=_tags_from_list(tag_descriptions[0].get("Tags")),
            metadata=_meta(item, ["DNSName", "Scheme", "VPCId", "AvailabilityZones"]),
            created_at=item.get("CreatedTime"),
        )


def _collect_sns(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "sns", region)
    for item in _pages(client, "list_topics", "Topics"):
        arn = item["TopicArn"]
        tags = _safe_call(client.list_tags_for_resource, ResourceArn=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::SNS::Topic",
            service_name="sns",
            region=region,
            account_id=account_id,
            resource_id=arn.rsplit(":", 1)[-1],
            current_tags=_tags_from_list(tags.get("Tags")),
        )


def _collect_sqs(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "sqs", region)
    response = _safe_call(client.list_queues, default={}) or {}
    for queue_url in response.get("QueueUrls", []):
        attrs = _safe_call(client.get_queue_attributes, QueueUrl=queue_url, AttributeNames=["All"], default={}) or {}
        arn = (attrs.get("Attributes") or {}).get("QueueArn")
        if not arn:
            continue
        tags = _safe_call(client.list_queue_tags, QueueUrl=queue_url, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::SQS::Queue",
            service_name="sqs",
            region=region,
            account_id=account_id,
            resource_id=queue_url.rsplit("/", 1)[-1],
            current_tags=tags.get("Tags") or {},
            metadata=attrs.get("Attributes") or {},
        )


def _collect_cloudwatch(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "cloudwatch", region)
    for item in _pages(client, "describe_alarms", "MetricAlarms"):
        name = item["AlarmName"]
        yield ResourceRecord(
            resource_arn=item.get("AlarmArn") or f"arn:aws:cloudwatch:{region}:{account_id}:alarm:{name}",
            resource_type="AWS::CloudWatch::Alarm",
            service_name="cloudwatch",
            region=region,
            account_id=account_id,
            resource_id=name,
            metadata=_meta(item, ["StateValue", "MetricName", "Namespace", "ComparisonOperator", "Threshold"]),
        )


def _collect_eks(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "eks", region)
    for name in _pages(client, "list_clusters", "clusters"):
        cluster = (_safe_call(client.describe_cluster, name=name, default={}) or {}).get("cluster", {})
        arn = cluster.get("arn") or f"arn:aws:eks:{region}:{account_id}:cluster/{name}"
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::EKS::Cluster",
            service_name="eks",
            region=region,
            account_id=account_id,
            resource_id=name,
            current_tags=cluster.get("tags") or {},
            metadata=_meta(cluster, ["status", "version", "endpoint", "logging", "encryptionConfig"]),
            created_at=cluster.get("createdAt"),
        )


def _collect_elasticache(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "elasticache", region)
    for item in _pages(client, "describe_cache_clusters", "CacheClusters", ShowCacheNodeInfo=False):
        cluster_id = item["CacheClusterId"]
        arn = item.get("ARN") or f"arn:aws:elasticache:{region}:{account_id}:cluster:{cluster_id}"
        tags = _safe_call(client.list_tags_for_resource, ResourceName=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::ElastiCache::CacheCluster",
            service_name="elasticache",
            region=region,
            account_id=account_id,
            resource_id=cluster_id,
            current_tags=_tags_from_list(tags.get("TagList")),
            metadata=_meta(item, ["Engine", "CacheClusterStatus", "CacheNodeType", "NumCacheNodes"]),
        )


def _collect_iam(session: boto3.Session, account_id: str) -> Iterable[ResourceRecord]:
    client = _client(session, "iam", "us-east-1")
    for item in _pages(client, "list_roles", "Roles"):
        yield ResourceRecord(
            resource_arn=item["Arn"],
            resource_type="AWS::IAM::Role",
            service_name="iam",
            region=GLOBAL_REGION,
            account_id=account_id,
            resource_id=item["RoleName"],
            current_tags=_tags_from_list(item.get("Tags")),
            metadata=_meta(item, ["Path", "MaxSessionDuration", "AssumeRolePolicyDocument"]),
            created_at=item.get("CreateDate"),
        )
    for item in _pages(client, "list_users", "Users"):
        yield ResourceRecord(
            resource_arn=item["Arn"],
            resource_type="AWS::IAM::User",
            service_name="iam",
            region=GLOBAL_REGION,
            account_id=account_id,
            resource_id=item["UserName"],
            current_tags=_tags_from_list(item.get("Tags")),
            metadata=_meta(item, ["Path", "PasswordLastUsed"]),
            created_at=item.get("CreateDate"),
        )


def _collect_cloudfront(session: boto3.Session, account_id: str) -> Iterable[ResourceRecord]:
    client = _client(session, "cloudfront", "us-east-1")
    for item in _pages(client, "list_distributions", "DistributionList.Items"):
        arn = item.get("ARN") or f"arn:aws:cloudfront::{account_id}:distribution/{item['Id']}"
        tags = _safe_call(client.list_tags_for_resource, Resource=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::CloudFront::Distribution",
            service_name="cloudfront",
            region=GLOBAL_REGION,
            account_id=account_id,
            resource_id=item["Id"],
            current_tags=_tags_from_list((tags.get("Tags") or {}).get("Items")),
            metadata=_meta(item, ["Status", "Enabled", "DomainName", "Aliases", "Origins", "DefaultCacheBehavior"]),
        )


def _collect_cloudtrail(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "cloudtrail", region)
    response = _safe_call(client.describe_trails, includeShadowTrails=False, default={}) or {}
    for item in response.get("trailList", []):
        arn = item.get("TrailARN") or f"arn:aws:cloudtrail:{region}:{account_id}:trail/{item['Name']}"
        tags = _safe_call(client.list_tags, ResourceIdList=[arn], default={}) or {}
        tag_lists = tags.get("ResourceTagList") or [{}]
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::CloudTrail::Trail",
            service_name="cloudtrail",
            region=region,
            account_id=account_id,
            resource_id=item["Name"],
            current_tags=_tags_from_list(tag_lists[0].get("TagsList")),
            metadata=_meta(item, ["HomeRegion", "S3BucketName", "IsMultiRegionTrail", "LogFileValidationEnabled"]),
        )


def _collect_config(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "config", region)
    response = _safe_call(client.describe_configuration_recorders, default={}) or {}
    for item in response.get("ConfigurationRecorders", []):
        name = item["name"]
        yield ResourceRecord(
            resource_arn=f"arn:aws:config:{region}:{account_id}:config-recorder/{name}",
            resource_type="AWS::Config::ConfigurationRecorder",
            service_name="config",
            region=region,
            account_id=account_id,
            resource_id=name,
            metadata=item,
        )


def _collect_acm(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "acm", region)
    for item in _pages(client, "list_certificates", "CertificateSummaryList"):
        arn = item["CertificateArn"]
        tags = _safe_call(client.list_tags_for_certificate, CertificateArn=arn, default={}) or {}
        detail = _safe_call(client.describe_certificate, CertificateArn=arn, default={}) or {}
        cert = detail.get("Certificate") or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::CertificateManager::Certificate",
            service_name="acm",
            region=region,
            account_id=account_id,
            resource_id=arn.rsplit("/", 1)[-1],
            current_tags=_tags_from_list(tags.get("Tags")),
            metadata=_meta(cert or item, ["DomainName", "Status", "Type", "NotAfter", "RenewalEligibility"]),
            created_at=cert.get("CreatedAt"),
        )


def _collect_kms(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "kms", region)
    for item in _pages(client, "list_keys", "Keys"):
        key_id = item["KeyId"]
        detail = (_safe_call(client.describe_key, KeyId=key_id, default={}) or {}).get("KeyMetadata", {})
        arn = detail.get("Arn") or f"arn:aws:kms:{region}:{account_id}:key/{key_id}"
        tags = _safe_call(client.list_resource_tags, KeyId=key_id, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::KMS::Key",
            service_name="kms",
            region=region,
            account_id=account_id,
            resource_id=key_id,
            current_tags=_tags_from_list(tags.get("Tags"), key_name="TagKey", value_name="TagValue"),
            metadata=_meta(detail, ["Enabled", "KeyState", "KeyManager", "KeySpec", "KeyUsage", "Origin"]),
            created_at=detail.get("CreationDate"),
        )


def _collect_guardduty(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "guardduty", region)
    for detector_id in _pages(client, "list_detectors", "DetectorIds"):
        detail = _safe_call(client.get_detector, DetectorId=detector_id, default={}) or {}
        yield ResourceRecord(
            resource_arn=f"arn:aws:guardduty:{region}:{account_id}:detector/{detector_id}",
            resource_type="AWS::GuardDuty::Detector",
            service_name="guardduty",
            region=region,
            account_id=account_id,
            resource_id=detector_id,
            metadata=detail,
        )


def _collect_securityhub(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "securityhub", region)
    hub = _safe_call(client.describe_hub, default=None)
    if not hub:
        return []
    arn = hub.get("HubArn") or f"arn:aws:securityhub:{region}:{account_id}:hub/default"
    return [
        ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::SecurityHub::Hub",
            service_name="securityhub",
            region=region,
            account_id=account_id,
            resource_id=arn.rsplit("/", 1)[-1],
            metadata=hub,
        )
    ]


def _collect_route53(session: boto3.Session, account_id: str) -> Iterable[ResourceRecord]:
    client = _client(session, "route53", "us-east-1")
    for item in _pages(client, "list_hosted_zones", "HostedZones"):
        zone_id = item["Id"].rsplit("/", 1)[-1]
        yield ResourceRecord(
            resource_arn=f"arn:aws:route53:::hostedzone/{zone_id}",
            resource_type="AWS::Route53::HostedZone",
            service_name="route53",
            region=GLOBAL_REGION,
            account_id=account_id,
            resource_id=zone_id,
            metadata=_meta(item, ["Name", "CallerReference", "Config", "ResourceRecordSetCount"]),
        )


def _collect_efs(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "efs", region)
    for item in _pages(client, "describe_file_systems", "FileSystems"):
        fs_id = item["FileSystemId"]
        arn = item.get("FileSystemArn") or f"arn:aws:elasticfilesystem:{region}:{account_id}:file-system/{fs_id}"
        tags = _safe_call(client.describe_tags, FileSystemId=fs_id, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::EFS::FileSystem",
            service_name="efs",
            region=region,
            account_id=account_id,
            resource_id=fs_id,
            current_tags=_tags_from_list(tags.get("Tags")),
            metadata=_meta(item, ["LifeCycleState", "PerformanceMode", "ThroughputMode", "Encrypted", "SizeInBytes"]),
            created_at=item.get("CreationTime"),
        )


def _collect_redshift(session: boto3.Session, account_id: str, region: str) -> Iterable[ResourceRecord]:
    client = _client(session, "redshift", region)
    for item in _pages(client, "describe_clusters", "Clusters"):
        cluster_id = item["ClusterIdentifier"]
        arn = f"arn:aws:redshift:{region}:{account_id}:cluster:{cluster_id}"
        tags = _safe_call(client.describe_tags, ResourceName=arn, default={}) or {}
        yield ResourceRecord(
            resource_arn=arn,
            resource_type="AWS::Redshift::Cluster",
            service_name="redshift",
            region=region,
            account_id=account_id,
            resource_id=cluster_id,
            current_tags=_tags_from_list(tags.get("TaggedResources"), key_name="Key", value_name="Value"),
            metadata=_meta(item, ["ClusterStatus", "NodeType", "NumberOfNodes", "Encrypted", "PubliclyAccessible"]),
            created_at=item.get("ClusterCreateTime"),
        )
