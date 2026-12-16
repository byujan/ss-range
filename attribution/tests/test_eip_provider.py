import boto3, pytest
from moto import mock_aws
from attribution.eip_provider import RotatingEipProvider

@mock_aws
def test_select_returns_bound_eip_and_excludes_unhealthy():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    img = ec2.describe_images(Owners=["amazon"])  # moto seeds images
    ami = img["Images"][0]["ImageId"]
    ids = []
    for _ in range(3):
        r = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t4g.micro")
        iid = r["Instances"][0]["InstanceId"]; ids.append(iid)
        alloc = ec2.allocate_address(Domain="vpc")
        ec2.associate_address(InstanceId=iid, AllocationId=alloc["AllocationId"])
    p = RotatingEipProvider(ec2, ids, healthy={ids[0], ids[1]})
    cands = p.list_candidates()
    assert len(cands) == 3
    for _ in range(20):
        ident = p.select("e1")
        assert ident.strategy == "rotating-eip"
        assert ident.node_id in {ids[0], ids[1]}   # never the unhealthy third
        assert ident.public_ip

@mock_aws
def test_select_captures_private_ip():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    r = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t4g.micro")
    iid = r["Instances"][0]["InstanceId"]
    alloc = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(InstanceId=iid, AllocationId=alloc["AllocationId"])
    p = RotatingEipProvider(ec2, [iid])
    ident = p.select("e1")
    assert ident.node_private_ip and ident.node_private_ip.startswith("10.")
