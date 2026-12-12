"""AWS API names used by the synthetic workloads. Names only; nothing here calls AWS.

Benign jobs and injected incidents draw from this one catalog, and both get their stage
from credwatch.ingest.normalize.stage_for. A generator never hands a detector a label.
"""

CATALOG = {
    "ec2": [
        "DescribeInstances", "DescribeVpcs", "DescribeSecurityGroups", "DescribeSubnets",
        "DescribeVolumes", "DescribeSnapshots", "DescribeImages", "DescribeRouteTables",
        "DescribeKeyPairs", "DescribeNatGateways", "GetPasswordData", "RunInstances",
        "CreateTags", "CreateSecurityGroup", "AuthorizeSecurityGroupIngress", "CreateSnapshot",
        "ModifyInstanceAttribute", "CreateKeyPair",
    ],
    "iam": [
        "ListUsers", "ListRoles", "ListPolicies", "ListAccessKeys", "ListAttachedUserPolicies",
        "ListAttachedRolePolicies", "GetUser", "GetRole", "GetAccountAuthorizationDetails",
        "GetAccountSummary", "CreateAccessKey", "CreateUser", "AttachUserPolicy",
        "PutUserPolicy", "CreateLoginProfile", "UpdateAssumeRolePolicy", "CreateRole",
        "AttachRolePolicy",
    ],
    "s3": [
        "ListBuckets", "GetBucketPolicy", "GetBucketAcl", "GetBucketLocation", "ListObjects",
        "GetObject", "GetBucketVersioning", "PutObject", "PutBucketPolicy", "CreateBucket",
        "DeleteObject",
    ],
    "sts": ["GetCallerIdentity", "AssumeRole", "GetSessionToken", "GetFederationToken"],
    "secretsmanager": [
        "ListSecrets", "GetSecretValue", "DescribeSecret", "CreateSecret", "PutSecretValue",
    ],
    "ssm": [
        "DescribeParameters", "GetParameter", "GetParametersByPath",
        "DescribeInstanceInformation", "PutParameter", "SendCommand", "StartSession",
    ],
    "kms": ["ListKeys", "DescribeKey", "ListAliases", "Decrypt", "GenerateDataKey", "CreateGrant"],
    "lambda": [
        "ListFunctions", "GetFunction", "CreateFunction", "UpdateFunctionCode", "InvokeFunction",
        "AddPermission",
    ],
    "bedrock": [
        "ListFoundationModels", "GetFoundationModel", "ListCustomModels",
        "GetModelInvocationLoggingConfiguration", "InvokeModel",
    ],
    "cloudtrail": ["DescribeTrails", "GetTrailStatus", "LookupEvents", "StopLogging"],
    "rds": ["DescribeDBInstances", "DescribeDBSnapshots", "CreateDBSnapshot", "ModifyDBInstance"],
    "ecr": ["GetAuthorizationToken", "DescribeRepositories", "BatchGetImage", "PutImage"],
    "ecs": [
        "DescribeClusters", "DescribeServices", "ListTasks", "DescribeTasks", "UpdateService",
        "RegisterTaskDefinition", "RunTask",
    ],
    "eks": ["DescribeCluster", "ListClusters", "ListNodegroups", "DescribeNodegroup"],
    "cloudformation": [
        "DescribeStacks", "ListStacks", "DescribeStackEvents", "CreateStack", "UpdateStack",
    ],
    "dynamodb": ["ListTables", "DescribeTable", "Scan", "GetItem", "PutItem"],
    "logs": [
        "DescribeLogGroups", "DescribeLogStreams", "GetLogEvents", "PutLogEvents",
        "CreateLogGroup",
    ],
    "cloudwatch": ["DescribeAlarms", "GetMetricData", "ListMetrics", "PutMetricData"],
    "sqs": ["ListQueues", "GetQueueAttributes", "SendMessage"],
    "sns": ["ListTopics", "Publish"],
    "events": ["ListRules", "PutRule", "PutTargets"],
    "organizations": ["DescribeOrganization", "ListAccounts"],
    "elasticloadbalancing": [
        "DescribeLoadBalancers", "DescribeTargetGroups", "DescribeTargetHealth",
        "RegisterTargets",
    ],
    "route53": ["ListHostedZones", "ListResourceRecordSets", "ChangeResourceRecordSets"],
    "autoscaling": ["DescribeAutoScalingGroups", "UpdateAutoScalingGroup"],
    "config": ["DescribeConfigRules", "DescribeComplianceByConfigRule"],
    "guardduty": ["ListDetectors", "GetDetector", "ListFindings"],
}  # fmt: skip

ALL = [f"{service}.{api}" for service, apis in CATALOG.items() for api in apis]
READS = [c for c in ALL if c.split(".")[1].startswith(("Describe", "List", "Get"))]


def calls(*services):
    return [c for c in ALL if c.split(".")[0] in services]
