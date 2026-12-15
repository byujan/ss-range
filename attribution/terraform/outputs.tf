output "control_plane_public_ip" {
  value = aws_eip.controlplane.public_ip
}

output "entry_vps_public_ip" {
  value = aws_eip.entry.public_ip
}

output "egress_instance_ids" {
  value = aws_instance.egress[*].id
}

output "egress_eip_allocation_ids" {
  value = aws_eip.pool[*].id
}

output "tor_host_instance_id" {
  value = aws_instance.tor.id
}

output "verifier_url" {
  value = "http://${aws_eip.verifier.public_ip}:8080"
}

output "entry_instance_id" {
  value = aws_instance.entry.id
}

output "tor_host_private_ip" {
  value = aws_instance.tor.private_ip
}
