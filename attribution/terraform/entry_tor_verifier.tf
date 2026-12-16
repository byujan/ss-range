resource "aws_instance" "entry" {
  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.entry.id, aws_security_group.internal.id]
  iam_instance_profile   = aws_iam_instance_profile.ssm.name
  user_data              = file("${path.module}/../nodes/entry_userdata.sh")
  source_dest_check      = false

  tags = {
    Name = "attrib-entry"
    Role = "entry"
  }
}

resource "aws_eip" "entry" {
  domain   = "vpc"
  instance = aws_instance.entry.id
}

resource "aws_instance" "tor" {
  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.internal.id]
  iam_instance_profile   = aws_iam_instance_profile.ssm.name
  user_data              = file("${path.module}/../nodes/tor_userdata.sh")

  tags = {
    Name = "attrib-tor"
    Role = "tor"
  }
}

resource "aws_eip" "tor" {
  domain   = "vpc"
  instance = aws_instance.tor.id
}

resource "aws_instance" "verifier" {
  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.internal.id, aws_security_group.verifier_public.id]
  iam_instance_profile   = aws_iam_instance_profile.ssm.name
  user_data              = file("${path.module}/../nodes/verifier_userdata.sh")

  tags = {
    Name = "attrib-verifier"
    Role = "verifier"
  }
}

resource "aws_eip" "verifier" {
  domain   = "vpc"
  instance = aws_instance.verifier.id
}
