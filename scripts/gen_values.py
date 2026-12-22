"""Templates whose property values go through functions and parameters, many of them wrong, as people write them.

    python3 scripts/gen_values.py <out dir> <count> <seed> <share with AWS::LanguageExtensions, 0 to 1>
    cd <out dir> && cfn-lint -f parseable -- *.json | sort > want; cfnrs -f parseable -- *.json | sort > got
    comm -13 want got    # lines cfnrs adds: must be empty
    comm -23 want got    # lines it still leaves out

`scripts/mutate.py` breaks the shape of good templates; this one keeps the shape and gets the values wrong. The two find
different gaps.
"""
import json,random,sys,os
RA,SO,HAT,LE=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),float(sys.argv[4]);R=random.Random(HAT);os.makedirs(RA,exist_ok=True)
A=lambda *x:R.choice(x)
PAR={"Env":{"Type":"String","AllowedValues":["dev","prod"],"Default":"dev"},"Name":{"Type":"String","Default":"my app"},"Size":{"Type":"Number","Default":7},"Big":{"Type":"Number","Default":999999},"Cidr":{"Type":"String","Default":"10.0.0.0/33"},
 "Arn":{"Type":"String","Default":"not-an-arn"},"Class":{"Type":"String","AllowedValues":["t3.micro","t9.huge"]},"Subs":{"Type":"CommaDelimitedList","Default":"a,b"},"Bare":{"Type":"String"},"Role":{"Type":"String","Default":"arn:aws:iam::123456789012:role/ok"},"Yes":{"Type":"String","AllowedValues":["true","false"]}}
def s(d=0):
    k=A("ref","ref","ref","ref","sub","sub","join","if","map","select","split","lit","att","json","pseudo") if d<3 else "lit"
    p=lambda:A(*PAR)
    return {"ref":lambda:{"Ref":p()},"sub":lambda:{"Fn::Sub":A("${Env}-x","${AWS::StackName}-${Name}","${Cidr}","${Arn}","plain","${Class}")},"join":lambda:{"Fn::Join":[A("-","",":"),[s(d+1),A("a","b"),s(d+1)]]},"if":lambda:{"Fn::If":[A("IsProd","IsDev"),s(d+1),A(s(d+1),{"Ref":"AWS::NoValue"})]},
     "map":lambda:{"Fn::FindInMap":["M",A({"Ref":"Env"},"dev",{"Ref":"AWS::Region"}),A("size","name","list")]},"select":lambda:{"Fn::Select":[A(0,1,"0"),A({"Ref":"Subs"},["x","y"],{"Fn::Split":[",",{"Ref":"Name"}]},{"Fn::GetAZs":""})]},"split":lambda:{"Fn::Select":[0,{"Fn::Split":["-",{"Ref":"Env"}]}]},
     "lit":lambda:A("x","10.0.0.0/16","t3.micro",128,"arn:aws:iam::123456789012:role/r",True),"att":lambda:{"Fn::GetAtt":[A("Q","Fn","B"),"Arn"]},"json":lambda:{"Fn::ToJsonString":{"a":A("b",{"Ref":"Env"}),"n":[1]}},"pseudo":lambda:{"Ref":A("AWS::Region","AWS::AccountId","AWS::Partition","AWS::StackName")}}[k]()
def res():
    return {"Q":{"Type":"AWS::SQS::Queue","Properties":{"QueueName":s(),"VisibilityTimeout":s(),"MessageRetentionPeriod":s(),"KmsMasterKeyId":s()}},
    "Fn":{"Type":"AWS::Lambda::Function","Properties":{"Handler":"a.b","Runtime":s(),"Role":s(),"Code":{"ZipFile":"x"},"Timeout":s(),"MemorySize":s(),"KmsKeyArn":s(),"Environment":{"Variables":{"A":s()}},"Architectures":[s()]}},
    "B":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":s(),"AccessControl":s(),"VersioningConfiguration":{"Status":s()}}},
    "I":{"Type":"AWS::EC2::Instance","Properties":{"InstanceType":s(),"ImageId":s(),"SubnetId":s(),"EbsOptimized":s(),"SecurityGroupIds":A([s()],{"Ref":"Subs"},s())}},
    "V":{"Type":"AWS::EC2::VPC","Properties":{"CidrBlock":s(),"EnableDnsSupport":s(),"InstanceTenancy":s()}},
    "G":{"Type":"AWS::EC2::SecurityGroup","Properties":{"GroupDescription":s(),"SecurityGroupIngress":[{"IpProtocol":s(),"FromPort":s(),"ToPort":s(),"CidrIp":s()}]}},
    "D":{"Type":"AWS::RDS::DBInstance","DeletionPolicy":"Delete","UpdateReplacePolicy":"Delete","Properties":{"Engine":s(),"DBInstanceClass":s(),"AllocatedStorage":s(),"MasterUsername":s(),"MasterUserPassword":{"Ref":"Bare"},"MultiAZ":s()}},
    "L":{"Type":"AWS::Logs::LogGroup","Properties":{"RetentionInDays":s(),"LogGroupName":s()}},
    "P":{"Type":"AWS::IAM::Role","Properties":{"RoleName":s(),"MaxSessionDuration":s(),"AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":s(),"Principal":{"Service":s()},"Action":"sts:AssumeRole"}]},"ManagedPolicyArns":[s()]}}}
for i in range(SO):
    r=res(); ks=R.sample(sorted(r),3); t={"AWSTemplateFormatVersion":"2010-09-09","Parameters":PAR,"Mappings":{"M":{"dev":{"size":"99999","name":"bad name","list":["a"]},"prod":{"size":"5","name":"ok","list":["b"]},"us-east-1":{"size":"1","name":"n","list":["c"]}}},"Conditions":{"IsProd":{"Fn::Equals":[{"Ref":"Env"},"prod"]},"IsDev":{"Fn::Equals":[{"Ref":"AWS::Region"},"us-west-2"]}},"Resources":{k:r[k] for k in ks}}
    for k in ks:
        if R.random()<.2: t["Resources"][k]["Condition"]=A("IsProd","IsDev")
    if R.random()<LE: t["Transform"]="AWS::LanguageExtensions"
    json.dump(t,open(f"{RA}/{i:05d}.json","w"),indent=1)
