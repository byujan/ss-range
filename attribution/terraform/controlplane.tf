resource "aws_instance" "controlplane" {
  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.cp_web.id, aws_security_group.internal.id]
  iam_instance_profile   = aws_iam_instance_profile.controlplane.name
  user_data              = file("${path.module}/../nodes/controlplane_userdata.sh")

  tags = {
    Name = "attrib-controlplane"
    Role = "controlplane"
  }
}

resource "aws_eip" "controlplane" {
  domain   = "vpc"
  instance = aws_instance.controlplane.id
}
