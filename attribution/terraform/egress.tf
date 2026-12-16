resource "aws_instance" "egress" {
  count                  = var.egress_count
  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.internal.id]
  iam_instance_profile   = aws_iam_instance_profile.ssm.name
  user_data              = file("${path.module}/../nodes/egress_userdata.sh")
  source_dest_check      = false

  tags = {
    Name = "attrib-egress-${count.index}"
    Role = "egress"
  }
}

resource "aws_eip" "pool" {
  count  = var.eip_pool_size
  domain = "vpc"
}

# Initial association: bind the first N EIPs to the N egress instances; the control
# plane re-associates the remaining pool EIPs at runtime.
resource "aws_eip_association" "initial" {
  count         = var.egress_count
  instance_id   = aws_instance.egress[count.index].id
  allocation_id = aws_eip.pool[count.index].id
}
