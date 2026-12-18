"""Write a template of about 1 MB (the CloudFormation size limit) built from ordinary resources: buckets, queues,
roles and functions joined by Ref, GetAtt, Sub and a condition. Used for the "1 MB template" line of the README.

Usage: python3 scripts/big_template.py OUT.yaml
Both cfn-lint and cfnrs report the same two findings on it (file over the size limit, over 500 resources).
"""
import sys

GROUP = """  Bucket{i}:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "${{Env}}-data-{i}"
      VersioningConfiguration:
        Status: Enabled
      Tags:
        - Key: team
          Value: platform
  Queue{i}:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: 60
      MessageRetentionPeriod: !If [IsProd, 1209600, 345600]
  Role{i}:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: {{Service: lambda.amazonaws.com}}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: read
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: [s3:GetObject, sqs:ReceiveMessage]
                Resource: [!Sub "${{Bucket{i}.Arn}}/*", !GetAtt Queue{i}.Arn]
  Fn{i}:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt Role{i}.Arn
      Code: {{ZipFile: "def handler(e, c): return e"}}
      Environment:
        Variables:
          QUEUE: !Ref Queue{i}
          BUCKET: !Ref Bucket{i}"""


def main() -> int:
    lines = ['AWSTemplateFormatVersion: "2010-09-09"', "Parameters:", "  Env:", "    Type: String",
             "    AllowedValues: [dev, prod]", "Conditions:", "  IsProd: !Equals [!Ref Env, prod]", "Resources:"]
    i = 0
    while sum(len(line) + 1 for line in lines) < 1_000_000:
        lines += GROUP.format(i=i).split("\n")
        i += 1
    if len(sys.argv) != 2:
        print("usage: python3 scripts/big_template.py OUT.yaml", file=sys.stderr)
        return 2
    with open(sys.argv[1], "w") as f:
        f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
