###############################################################################
# General
###############################################################################

variable "aws_region" {
  description = "AWS region to deploy the stack into."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Short lowercase project name used as a prefix for all resource names."
  type        = string
  default     = "webapp"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,15}$", var.project_name))
    error_message = "project_name must be 2-16 characters, start with a letter, and contain only lowercase letters, digits and hyphens."
  }
}

variable "environment" {
  description = "Deployment environment."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "tags" {
  description = "Additional tags applied to every resource."
  type        = map(string)
  default     = {}
}

###############################################################################
# Network
###############################################################################

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zone_count" {
  description = "Number of Availability Zones to spread the subnets across."
  type        = number
  default     = 2

  validation {
    condition     = var.availability_zone_count >= 2 && var.availability_zone_count <= 4
    error_message = "availability_zone_count must be between 2 and 4."
  }
}

###############################################################################
# Compute / Load balancing
###############################################################################

variable "ami_id" {
  description = "Optional AMI ID override. When empty, the latest Amazon Linux 2023 AMI is used."
  type        = string
  default     = ""
}

variable "instance_type" {
  description = "EC2 instance type for the application tier."
  type        = string
  default     = "t3.micro"
}

variable "key_name" {
  description = "Optional EC2 key pair name. Leave empty to rely on SSM Session Manager only."
  type        = string
  default     = ""
}

variable "root_volume_size" {
  description = "Size (GiB) of the encrypted root EBS volume."
  type        = number
  default     = 20
}

variable "asg_min_size" {
  description = "Minimum size of the application Auto Scaling group."
  type        = number
  default     = 2
}

variable "asg_max_size" {
  description = "Maximum size of the application Auto Scaling group."
  type        = number
  default     = 4
}

variable "asg_desired_capacity" {
  description = "Desired capacity of the application Auto Scaling group."
  type        = number
  default     = 2
}

variable "alb_deletion_protection" {
  description = "Enable deletion protection on the Application Load Balancer."
  type        = bool
  default     = false
}

###############################################################################
# Database
###############################################################################

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t3.micro"
}

variable "db_engine_version" {
  description = "PostgreSQL engine version. The major version drives the parameter group family."
  type        = string
  default     = "15.7"
}

variable "db_name" {
  description = "Initial database name."
  type        = string
  default     = "appdb"
}

variable "db_username" {
  description = "Master username for the database."
  type        = string
  default     = "appadmin"
}

variable "db_password" {
  description = "Master password for the database. Supply via TF_VAR_db_password or a secrets backend."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.db_password) >= 12
    error_message = "db_password must be at least 12 characters long."
  }
}

variable "db_allocated_storage" {
  description = "Initial allocated storage (GiB)."
  type        = number
  default     = 20
}

variable "db_max_allocated_storage" {
  description = "Upper storage limit (GiB) for RDS storage autoscaling."
  type        = number
  default     = 100
}

variable "db_multi_az" {
  description = "Deploy the database as a Multi-AZ instance."
  type        = bool
  default     = false
}

variable "db_backup_retention_period" {
  description = "Number of days to retain automated backups."
  type        = number
  default     = 7
}

variable "db_deletion_protection" {
  description = "Enable deletion protection on the database."
  type        = bool
  default     = false
}

variable "db_skip_final_snapshot" {
  description = "Skip the final snapshot when the database is destroyed."
  type        = bool
  default     = false
}

###############################################################################
# Observability
###############################################################################

variable "log_retention_days" {
  description = "CloudWatch Logs retention period in days."
  type        = number
  default     = 30
}

variable "alarm_email" {
  description = "Optional email address subscribed to the CloudWatch alarm SNS topic."
  type        = string
  default     = ""
}