variable "region" {
  type    = string
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "t4g.micro"
}

variable "egress_count" {
  type    = number
  default = 3
}

variable "eip_pool_size" {
  type    = number
  default = 8 # requires EIP quota >= this
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "ami_id" {
  type = string # arm64 AL2023 for t4g
}

variable "admin_cidr" {
  type = string # your IP/32 for control-plane web access
}
