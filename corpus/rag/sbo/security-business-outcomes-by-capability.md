# Security Business Outcomes by AWS CAF Security Capability

## Introduction

This guide lists common security business outcomes in AWS, with objective metrics that show whether each outcome was achieved. For each outcome it names the stakeholders, the AWS services that support it, and the technical and governance outcomes that achieve it. The outcomes are organized by the nine capabilities of the AWS Cloud Adoption Framework (AWS CAF) Security perspective: Security Governance, Threat Detection, Data Protection, Security Assurance, Vulnerability Management, Application Security, Identity and Access Management, Infrastructure Protection, and Incident Response.

The AWS CAF Security perspective helps organizations achieve their cloud transformation goals while maintaining the confidentiality, integrity, and availability of their data and cloud workloads. Each capability below has one or more outcomes. They are common objectives, so an outcome may need small changes to fit a customer's stakeholders, and some customers need outcomes of their own. Reviewing the outcomes and their metrics with key stakeholders periodically keeps them aligned with the business.

## Using this guidance in an implementation plan

- Each capability heading below is one of the security capabilities an EPIC can carry, spelled in the plan as: Security governance, Threat detection, Data protection, Security assurance, Vulnerability management, Application security, Identity and access management, Infrastructure protection, and Incident response.
- A Key Customer Outcome can serve as an EPIC's business goal, adapted to what the customer said they want to achieve.
- Supporting Technical Outcomes and Supporting Governance Outcomes are candidate user stories and technical requirements.
- Supporting Metrics are candidate success criteria. State each one as a measurable condition in the customer's environment.
- When no outcome here fits the customer's goal, define one the same way: the customer outcome, the technical and governance outcomes that achieve it, and the metrics that show it was achieved.

## Outcome Template

Each outcome below follows this template.

### Customer Profile

**Key Customer Outcome:** Defines the key customer outcome. What is the business or stakeholder trying to achieve?

**Key Customer Stakeholder(s):** Identifies the key stakeholders for the outcome. These are the people that will be engaged to ensure the outcome properly articulates their needs.

### Technical Profile

**Key Related AWS Services:** Defines AWS services that can be used to deliver the business outcome.

**Supporting Technical Outcomes:** Lists high-level technical recommendations needed to meet the customer outcome.

**Supporting Governance Outcomes:** Defines supporting governance controls that are required for customer business outcomes (optional).

### Supporting Metrics

Define metrics that demonstrate if the customer outcome was achieved. The two metric types are:

- **Customer Adoption Metric:** Measures if the capability has been deployed and used within production.
- **Customer Health Metric:** Measures ongoing usage of the capability.

## Security Governance

Develop and communicate security roles, responsibilities, policies, processes, and procedures

### Governance Outcome #1

**Key Customer Outcome:** Gain trust with customers by aligning with AWS Foundational Best Practices and ongoing assessment against security policies, processes, and procedures.

**Key Customer Stakeholder:** CISO, CIO

**Key Related AWS Services:** AWS Security Hub, AWS Config

**Supporting Governance Outcomes:**
- Define specific recommendations on policies, processes, and procedures that are required for customer security operations.

**Supporting Metrics:**
- Customer Adoption: Number of standards that have been documented and approved
- Customer Health: Percent of applications that comply with documented standards

## Threat Detection

Understand and identify potential security misconfigurations, threats, or unexpected behaviors

### Threat Detection Outcome #1

**Key Customer Outcome:** Increase visibility and detection speed of cloud incidents to lower risk and enable accelerated use and development of cloud resources.

**Key Customer Stakeholder:** CISO, CIO

**Key Related AWS Services:** Amazon CloudWatch, Amazon GuardDuty, AWS Security Hub, AWS Trusted Advisor

**Supporting Technical Outcomes:**
- Implement Amazon GuardDuty, AWS Security Hub, Amazon CloudWatch, and AWS Trusted Advisor for aggregated security alerts and findings.

**Supporting Metrics:**
- Customer Health: Percent reduction in average time to respond to incident; Percent of threats discovered that are false positives

## Data Protection

Maintain visibility and control over data and how it is accessed and used in your organization

### Data Protection Outcome #1

**Key Customer Outcome:** Ensure data confidentiality and integrity for data in transit across all cloud environments.

**Key Customer Stakeholder:** CIO, CISO, CDO

**Key Related AWS Services:** AWS PrivateLink, AWS Certificate Manager (ACM), AWS Private CA

**Supporting Technical Outcomes:**
- ACM implementation with certificate signing and a trusted authority for endpoints
- Implement Service Control Policies (SCPs) that enforce encryption in transit

**Supporting Metrics:**
- Customer Adoption: Percentage of AWS accounts subject to data protection (encryption in transit) SCPs; Percentage of instances (EC2, containers) using ACM or Private CA issued certificates; Percentage of services using ACM/Private CA certificates; Percentage of ALBs using ACM certificates; Percentage of clients configured to trust AWS Private CA root authority
- Customer Health: Percentage of Load Balancers that require encrypted communications; Percentage of API Gateways that require encrypted communications; Percentage of cloud traffic that is encrypted in transit

### Data Protection Outcome #2

**Key Customer Outcome:** Ensure data confidentiality and integrity for data at rest across all cloud environments.

**Key Customer Stakeholder:** CIO, CISO, CDO

**Key Related AWS Services:** AWS Key Management Service (AWS KMS), Amazon S3, Amazon EBS, Amazon Macie

**Supporting Technical Outcomes:**
- Enable detective controls that identify unencrypted resources
- Add SCPs that enforce encryption at rest
- Enable EBS default encryption
- Enable encryption on S3
- Batch encrypt unencrypted objects in S3

**Supporting Metrics:**
- Customer Adoption: Percentage of AWS accounts subject to data protection (encryption at rest) SCPs; Percentage of accounts with EBS encryption enabled by default; Percentage of S3 buckets scanned by Macie
- Customer Health: Percentage of resources using data classification tags; Percentage of S3 objects with data classification tags; Percentage of S3 buckets with data classification tags; Number of unencrypted EBS volumes/snapshots that have been encrypted; Number of unencrypted S3 buckets/objects that have been encrypted; Number of unencrypted objects Amazon Macie identified as containing sensitive data

## Security Assurance

Monitor, evaluate, manage, and improve the effectiveness of your security and privacy programs

### Security Assurance Outcome #1

**Key Customer Outcome:** Ensure security and privacy programs are met by evaluating effectiveness of controls and validating security assessments.

**Key Customer Stakeholders:** CISO

**Key Related AWS Services:** AWS Control Tower, AWS Artifact, AWS Security Hub, AWS Config, AWS Audit Manager

**Supporting Technical Outcomes:**
- Conduct a security assessment to identify gaps in customer's security posture

**Supporting Metrics:**
- Customer Adoption: Percent of security gaps remediated
- Customer Health: Percent of resources that are compliant

## Vulnerability Management

Continuously identify, classify, remediate, and mitigate security vulnerabilities

### Vulnerability Management Outcome #1

**Key Customer Outcome:** Reduce risk from security misconfiguration in cloud resources via continuous assessment, identification, and remediation of vulnerabilities

**Key Customer Stakeholder:** CIO, CISO, Security Director

**Key Related AWS Services:** AWS Security Hub, AWS Config

**Supporting Technical Outcomes:**
- Implement cloud posture management scanning in every account using Infrastructure as Code (IaC)
- Implement cloud posture management reporting and remediation

**Supporting Metrics:**
- Customer Adoption: Percentage of accounts successfully running weekly cloud posture assessments
- Customer Health: Time to remediate non-compliant cloud resources; Percentage of non-compliant cloud resources; Percentage of compliance to CIS AWS Foundations Benchmark Controls; Percentage of compliance to AWS Foundational Best Practices; Percentage of compliance to PCI DSS controls

### Vulnerability Management Outcome #2

**Key Customer Outcome:** Reduce security risk from host level vulnerabilities in production systems via continuous assessment, identification, and reporting of security issues

**Key Customer Stakeholder:** CIO, CISO, Security Director

**Key Related AWS Services:** AWS Systems Manager, Amazon Inspector

**Supporting Technical Outcomes:**
- Implement Amazon Inspector to assess and report on compliance of all compute systems in the cloud to expected set of controls
- Deploy AWS Systems Manager to patch, remediate, and report on vulnerabilities of systems

**Supporting Metrics:**
- Customer Adoption: Percent of systems successfully running weekly system posture assessments; Percent of systems with SSM agent installed; Percent of systems reporting to SSM
- Customer Health: Percent of systems successfully running weekly system posture assessments; Time to remediate non-compliant systems; Percent of non-compliant systems; Time to patch from patch release

### Vulnerability Management Outcome #3

**Key Customer Outcome:** Develop a pipeline with standards and processes for deploying hardened AMI images

**Key Customer Stakeholder:** CIO, CISO, Security Director, DevOps

**Key Related AWS Services:** Amazon EC2, EC2 Image Builder, Amazon ECR

**Supporting Technical Outcomes:**
- Develop system standards, processes, and pipelines to deploy hardened AMI images

**Supporting Metrics:**
- Customer Adoption: Percentage of systems with a hardened AMI defined
- Customer Health: Percentage of systems deployed using hardened AMIs

### Vulnerability Management Outcome #4

**Key Customer Outcome:** Ensure container security meets AWS recommended best practices

**Key Customer Stakeholder:** CIO, CISO, Security Director

**Key Related AWS Services:** Amazon EKS, Amazon ECS

**Supporting Technical Outcomes:**
- Build container security guardrails for microservices and containerized application development on AWS
- Document a minimum security baseline (MSB) for containerized workloads based on AWS best practices

**Supporting Metrics:**
- Customer Adoption: Percent of containerized workloads with a hardened AMI defined; Percent of containerized workloads that comply with security guardrails
- Customer Health: Percent of guardrails that apply to all containerized workloads; Percent of containerized workloads deployed using hardened AMIs

## Application Security

Detect and address security vulnerabilities during the software development process

### Application Security Outcome #1

**Key Customer Outcome:** Integrate security tools into DevOps pipelines to reduce vulnerabilities introduced by IaC and accelerate deployment

**Key Customer Stakeholder:** CISO, Security Director

**Key Related AWS Services:** AWS CodePipeline, AWS CodeDeploy, AWS CodeBuild, AWS CodeCommit

**Supporting Technical Outcomes:**
- Enforce IaC security standards through code scanning
- Validation and enforcement of tagging in IaC pipelines

**Supporting Metrics:**
- Customer Adoption: Percentage of code deployed through pipelines
- Customer Health: Percent reduction of cloud infrastructure vulnerabilities deployed via code; Percent of resources that are properly tagged; Total number of findings discovered that prevented deployment (measures risk prevented); Average number of findings per job

## Identity and Access Management (IAM)

Manage identities and permissions at scale

### IAM Outcome #1

**Key Customer Outcome:** Harden customer's identity and access perimeter to reduce risk of abuse or misuse by setting defined policy guardrails.

**Key Customer Stakeholder(s):** CIO, CISO

**Key Related AWS Services:** AWS Organizations, Service Control Policies (SCPs)

**Supporting Technical Outcomes:**
- Add IAM controls to maintain secure access perimeter and maintain least privilege
- Add SCPs to align customer with CIS AWS Foundations Benchmark v1.2.0 level 1-2 and AWS Foundational IAM best practices standards
- Implement IAM credential reports

**Supporting Metrics:**
- Customer Adoption: Percentage of AWS accounts using SCP enforcement of IAM controls; Percentage of resources using permission boundaries
- Customer Health: Percentage of resources that comply with CIS AWS Foundations Benchmark controls for IAM; Percentage of resources that comply with AWS Foundational Best Practices for IAM

### IAM Outcome #2

**Key Customer Outcome:** Provide secure access and accelerate provisioning of new users by increasing visibility, auditing permissions, and measuring against best practices to drive down risk.

**Key Customer Stakeholder(s):** CIO, CISO

**Key Related AWS Services:** IAM Access Analyzer, AWS CloudTrail

**Supporting Technical Outcomes:**
- Enable visibility to cross account roles and access using IAM Access Analyzer
- Implement open source or third-party tools to enhance visibility into IAM access patterns and permissions

**Supporting Governance Outcomes:**
- Define governance and IaC templates for predefined access

**Supporting Metrics:**
- Customer Adoption: Percentage of user accounts replaced by role based access; Percentage of access requests that are automated
- Customer Health: Percentage of users utilizing least privilege roles

### IAM Outcome #3

**Key Customer Outcome:** Implement centralized authorization logic using Amazon Verified Permissions and Cedar policies to enhance security and streamline access management across applications.

**Key Customer Stakeholder(s):** CISO, Application Security Architect, Cloud Security Engineer

**Key Related AWS Services:** Amazon Verified Permissions, Amazon Cognito, AWS Lambda, Amazon API Gateway

**Supporting Technical Outcomes:**
- Develop and deploy Cedar-based policies for fine-grained authorization for application component access models
- Integrate Verified Permissions with existing identity providers (e.g., Amazon Cognito, OIDC)
- Implement Lambda authorizers to enforce Cedar policies on API Gateway APIs for applications
- Configure policy stores and templates in Verified Permissions for scalable policy management

**Supporting Governance Outcomes:**
- Implement versioning and change management for Cedar policies
- Define access controls for policy stores to ensure secure policy management

**Supporting Metrics:**
- Customer Adoption: Percentage of applications integrated with Verified Permissions
- Customer Health: Number of authorization requests processed by Verified Permissions per month

## Infrastructure Protection

Validate that systems and services within your workload are protected

### Infrastructure Protection Outcome #1

**Key Customer Outcome:** Ensure customer's network is resilient to external and internal threats by hardening cloud infrastructure and enabling continuous network monitoring.

**Key Customer Stakeholder:** CISO, CIO, Network admin

**Key Related AWS Services:** AWS WAF, AWS Shield, AWS Network Firewall, AWS Firewall Manager, Amazon GuardDuty

**Supporting Technical Outcomes:**
- Implement next generation firewall to manage and inspect network traffic
- Implement AWS WAF firewall and managed rules to inspect inbound traffic to protect web facing applications from threats
- Provide capability to audit security groups and firewall rules

**Supporting Metrics:**
- Customer Adoption: Percentage of web applications deployed in AWS that are protected with managed AWS WAF rule groups; Percentage of inbound traffic inspected by NGFW; Percentage of outbound traffic inspected by NGFW; Number of AWS WAF rules running in blocking mode; Number of AWS WAF web ACLs implemented
- Customer Health: Percent reduction of non-essential traffic to web applications; Percent reduction of web application security events that reach the application from the Internet; Number of inline events blocked or remediated before egress to the Internet; Number of inline events blocked or remediated before ingress from the Internet

### Infrastructure Protection Outcome #2

**Key Customer Outcome:** Minimize security risks from cloud operations by automating cloud governance.

**Key Customer Stakeholder:** CIO, CISO

**Key Related AWS Services:** AWS Config, Tag policies

**Supporting Technical Outcomes:**
- Tag policies enabled and configured
- Implement validation and enforcement of tagging strategy for deployed resources
- Validation and enforcement of tagging in IaC pipelines

**Supporting Governance Outcomes:**
- Define and formalize tagging requirements
- Define a tagging library of required and optional tags per resource type

**Supporting Metrics:**
- Customer Adoption: Percentage of resources that comply with tagging requirements
- Customer Health: Percentage of resources that comply with tagging requirements; Average time to remediate resources that do not comply with tagging requirements; Percent of resources flagged in pipelines that do not comply with tagging requirements

### Infrastructure Protection Outcome #3

**Key Customer Outcome:** Minimize security misconfigurations in deployed cloud resources by defining and implementing policies as code for enforcement of secure Infrastructure as Code (IaC).

**Key Customer Stakeholder:** CISO, Director of Infrastructure, VP of Technology, Cloud Engineers, DevOps Engineers, Security Architects

**Key Related AWS Services:** AWS CloudFormation, CloudFormation hooks, CloudFormation Guard

**Supporting Technical Outcomes:**
- Enable and configure CloudFormation Guard hooks for common AWS resources (e.g., EC2 instances, S3 buckets, Lambda functions)
- Implement validation and enforcement of secure configurations in IaC pipelines using CloudFormation Guard
- Validation and enforcement of tagging in IaC pipeline

**Supporting Governance Outcomes:**
- Define and formalize a policy as code library with required configurations and attributes per resource type
- Establish a review and approval process for policy changes to ensure alignment with security and compliance requirements
- Implement version control and change management for policy as code to maintain auditability and traceability

**Supporting Metrics:**
- Customer Adoption: Percentage of AWS resources compliant with policy as code configuration standards; Number of security standard findings reduced through proactive policy enforcement
- Customer Health: Percentage of AWS resources compliant with policy as code configuration standards; Percent of resources detected in pipelines that do not comply with policy as code configuration standards

## Incident Response

Reduce potential harm by effectively responding to security incidents

### Incident Response Outcome #1

**Key Customer Outcome:** Reduce time to remediate cloud incidents.

**Key Customer Stakeholder:** CIO, CISO

**Key Related AWS Services:** Amazon GuardDuty, Amazon Detective, Amazon CloudWatch, AWS CloudTrail

**Supporting Technical Outcomes:**
- Create playbooks for common IR scenarios, train incident responders on playbooks, and run simulated table top exercises.

**Supporting Metrics:**
- Customer Adoption: Percent of incident responders trained on cloud incident response
- Customer Health: Percent of incident responders trained on cloud incident response; Percent (or x of y) tabletop scenarios successfully executed; Percent reduction in total average time to respond to an incident
