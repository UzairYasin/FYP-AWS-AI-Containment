# Public datasets

No verified attack labels. Not used for scoring.

## flaws
- Files read: 20
- Events: 1939207
- Date range: 2017-02-12T19:57:06Z to 2020-10-07T21:03:30Z
- Distinct identities: 118
- Events with an error: 77.7%
- Missing fields: none
- Files not parsed: 0
- Top event names: RunInstances (1323105), DescribeSnapshots (102510), AssumeRole (79322), GetBucketAcl (42651), DescribeInstances (18935), GetCallerIdentity (17128), GetPolicyVersion (14783), ListBuckets (13362), DescribeSpotPriceHistory (10720), DescribeSnapshotAttribute (9114), DescribeVpcs (7072), ListFunctions202224 (6593), CreateDefaultVpc (6431), ListEntitiesForPolicy (6329), DescribeSecurityGroups (5975), DescribeLoadBalancers (5963), ListPolicyVersions (5572), GetPolicy (5402), DescribeKeyPairs (4977), CreateKeyPair (4500)
- Source: https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/
- Licence: not confirmed
- Downloaded: 2 Jan 2027
- Intended use: check that our code handles large, unfamiliar CloudTrail logs. Not used for scoring.
- Note: 68% of events are RunInstances and 77.7% of all events are errors, so it does not represent normal activity.

## invictus
- Files read: 55
- Events: 2900
- Date range: 2023-07-10T11:42:18Z to 2023-07-10T12:37:50Z
- Distinct identities: 16
- Events with an error: 10.3%
- Missing fields: none
- Files not parsed: 0
- Top event names: Decrypt (178), DescribeRouteTables (163), GetUser (130), DescribeParameters (122), ListTagsForResource (88), GetParameter (82), DeleteParameter (78), PutParameter (67), GetSecretValue (60), DescribeNatGateways (54), AssumeRole (49), DescribeEventAggregates (48), DescribeVpcAttribute (48), DescribeOrderableDBInstanceOptions (45), DescribeVpcs (43), GetBucketAcl (42), Encrypt (42), DescribeAccountAttributes (41), DescribeSubnets (40), ListAttachedRolePolicies (39)
- Source: https://github.com/invictus-ir/aws_dataset
- Licence: MIT
- Downloaded: 2 Jan 2027
- Intended use: check our code on Stratus attack logs from another account. Not used for scoring.
- Note: covers under one hour on 10 Jul 2023 and includes the tool's setup and cleanup calls.