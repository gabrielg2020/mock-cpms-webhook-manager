# The database is kept on a volume of its own. The server's root disk is deleted with the
# server, and the server is replaced whenever its user data changes; this volume is kept
# and attached to whichever server is current.

locals {
  # Data Lifecycle Manager snapshots every volume that carries this tag.
  snapshot_tag = { Backup = "daily" }

  # Every snapshot in this region. A snapshot's ARN has no account ID in it.
  all_snapshots = "arn:aws:ec2:${data.aws_region.current.region}::snapshot/*"
}

resource "aws_ebs_volume" "data" {
  # Read from the subnet and not from the instance. The instance's zone is not known while
  # the instance is being replaced, so Terraform would plan to replace the volume as well.
  availability_zone = data.aws_subnet.app.availability_zone
  type              = "gp3"
  size              = 1
  encrypted         = true

  tags = merge(local.snapshot_tag, {
    Name = "${local.name}-data"
  })

  lifecycle {
    prevent_destroy = true
  }
}

# A volume is attached to one instance at a time. When the instance is replaced, Terraform
# removes this attachment first, then destroys the old instance, creates the new one and
# attaches the volume to it. That order depends on the instance being destroyed before its
# replacement is created, so the instance must never be given create_before_destroy.
resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.app.id

  # Stopping the instance first lets the app close the database and the system unmount the
  # filesystem, so the volume is never taken from under a running database.
  stop_instance_before_detaching = true
}

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "snapshots_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["dlm.amazonaws.com"]
    }

    # Only a lifecycle policy in this account and region can make the service use the role.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:dlm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:policy/*"]
    }
  }
}

resource "aws_iam_role" "snapshots" {
  name               = "${local.name}-snapshots"
  description        = "Lets Data Lifecycle Manager snapshot the data volume every day and delete the snapshots it no longer keeps"
  assume_role_policy = data.aws_iam_policy_document.snapshots_trust.json
}

data "aws_iam_policy_document" "snapshots" {
  # Describe actions cannot be limited to a resource.
  statement {
    sid = "FindVolumesAndSnapshots"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeSnapshots",
      "ec2:DescribeVolumes",
    ]
    resources = ["*"]
  }

  statement {
    sid     = "SnapshotTheDataVolume"
    actions = ["ec2:CreateSnapshot"]
    resources = [
      aws_ebs_volume.data.arn,
      local.all_snapshots,
    ]
  }

  statement {
    sid       = "TagSnapshots"
    actions   = ["ec2:CreateTags"]
    resources = [local.all_snapshots]
  }

  statement {
    sid       = "DeleteSnapshotsOfTheDataVolume"
    actions   = ["ec2:DeleteSnapshot"]
    resources = [local.all_snapshots]

    condition {
      test     = "ArnEquals"
      variable = "ec2:ParentVolume"
      values   = [aws_ebs_volume.data.arn]
    }
  }
}

resource "aws_iam_role_policy" "snapshots" {
  name   = "snapshot-data-volume"
  role   = aws_iam_role.snapshots.id
  policy = data.aws_iam_policy_document.snapshots.json
}

resource "aws_dlm_lifecycle_policy" "data" {
  description        = "Daily snapshots of the ${local.name} data volume"
  execution_role_arn = aws_iam_role.snapshots.arn
  state              = "ENABLED"

  policy_details {
    resource_types = ["VOLUME"]
    target_tags    = local.snapshot_tag

    schedule {
      name      = "Daily"
      copy_tags = true

      # The time is in UTC. The snapshot starts within the hour after it.
      create_rule {
        interval      = 24
        interval_unit = "HOURS"
        times         = ["03:00"]
      }

      # A count and not an age: if snapshots ever stop being taken, the last seven stay
      # instead of expiring one by one until there is no backup left.
      retain_rule {
        count = 7
      }
    }
  }

  tags = {
    Name = "${local.name}-data"
  }

  # The policy names only the role, so without this it could exist before the role has
  # its permissions.
  depends_on = [aws_iam_role_policy.snapshots]
}
