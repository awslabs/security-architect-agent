# Security Business Outcomes by Pillar

## Overview

This document outlines the expected business outcomes, the technical outcomes that support them, and measurable metrics that show the outcomes were achieved, for five security pillars: Identity and Access Management (IAM), Detective Controls, Infrastructure Security, Data Protection, and Incident Response.

## Using this guidance in an implementation plan

- Each pillar corresponds to one of the security capabilities an EPIC can carry: IAM to Identity and access management, Detective Controls to Threat detection, Infrastructure Security to Infrastructure protection, Data Protection to Data protection, and Incident Response to Incident response.
- Customer Business Outcomes can serve as an EPIC's business goal, adapted to what the customer said they want to achieve.
- Customer Technical Outcomes are candidate user stories and technical requirements.
- Measurable Metrics are candidate success criteria. State each one as a measurable condition in the customer's environment.
- Start from the customer's business outcomes. Once they are agreed and prioritized, identify the technical outcomes that support them and build the backlog from those. Business outcomes should be measurable, and the customer should agree which metrics show that each one was achieved.

## Program Level Outcomes

**Customer Business Outcomes:**
- Cloud native security tooling configured according to AWS Security Best Practice
- Directive, Preventative, Detective and Responsive controls
- AWS account hardening according to customer security or 3rd party (NIST, CIS) frameworks
- The confidence to move or develop mission critical workloads in AWS through technical controls configured to the customer's desired security baseline

**Key Customer Outcomes:**
- Reduce Risk - Improve Compliance
- Reduce Risk - Reduce data loss
- Increase Productivity - Reduce Bottlenecks
- Reduce Risk - Reduce Detection lag

## Identity & Access Management (IAM): Pillar Level Outcomes

**Customer Business Outcomes:**
- Reduce time required to get started with AWS by leveraging a fully automated and secure solution incorporating AWS best practices
- Increased agility - Ability to enforce account level controls and spin up new environments for end users on-demand

**Customer Technical Outcomes:**
- Provide segregation between AWS accounts to mirror / support the business organizational model.
- Central view / management of AWS accounts.
- Use federated identities for controlling access.
- Create new framework for AWS accounts to be adopted within customer - this will be based on best practice and will include:
  - Definition of an AWS account-creation process within customer.
  - Definition of a company-wide AWS usage policy.
  - Creation of a security account structure for managing multiple accounts.
- Ability to have greater control / insight on security and compliance of items within AWS.
- Define a plan to implement the accounts aligned with the roadmap for products / applications / services being released by customer.
- Reduced time to implement new account standardization
- Reduced blast radius

**Measurable Metrics:**
- Business Metrics: Time to get access to AWS
- Technical Metrics: Time to deploy IAM at scale

## Detective Control: Pillar Level Outcomes

**Customer Business Outcomes:**
- Documented strategy for implementing detective controls in your AWS accounts.
- Documented strategy for aggregating logs.
- Documented strategy for monitoring security events.
- Documented strategy for integrating AWS detective controls into an overall corporate security strategy.

**Customer Technical Outcomes:**

AWS CloudTrail:
- Automated centralization of CloudTrail logs.
- Documented playbooks and runbooks for analyzing CloudTrail logs.

Amazon GuardDuty:
- Automated configuration of GuardDuty at scale.
- Automated centralization of GuardDuty findings.
- Documented playbooks and runbooks for analyzing GuardDuty findings.
- Documented strategy for tuning and filtering GuardDuty findings.

AWS Security Hub:
- Automated configuration of Security Hub at scale, including enabling Center for Internet Security (CIS) AWS Foundations Benchmark
- Automated centralization of Security Hub findings.
- Documented playbooks and runbooks for analyzing findings within Security Hub.
- Assessment of applicable Partner integrations
- Documented strategy for filtering Security Hub findings.

AWS Config:
- Automated configuration of Config at scale.
- Automated aggregation of Config recorder records.
- Automated deployment of Config Rules to meet documented security strategy.

Responsive Control Options:
- Options for responsive controls, including Security Hub custom actions and AWS Config remediation

Instance logs:
- Automated solution for capture and centralization of operating system, database, and application logs from EC2 instances.

Log Analysis:
- Automated ingestion of AWS logs into SIEM.
- Log data sources are available to log consumers.
- Documented playbooks and runbooks for querying logs.

**Measurable Metrics:**
- Accelerate path-to-prod to production by reducing human manual tasks: % of compliance issue not requiring the intervention of a security professional.
- Improve the Security Posture: % automated checks for compliance on the customer-defined Security Baseline; # of Rules deployed and # of Account covered; # of AllowList items
- Reduce exposure time on deviation: % of reduction on remediation time on non-compliance; % of reduction of the age of existing deviations.

## Infrastructure Security: Pillar Level Outcomes

**Customer Business Outcomes:**
- Ensure your AWS environment is secure
- Reduce time required to get started with AWS by leveraging a fully automated and secure solution incorporating AWS best practices

**Customer Technical Outcomes:**
- Build a secure foundation for your infrastructure
- Build controls for advanced use-cases like edge security, serverless, hybrid environments, and microservices.
- Documented security playbooks and runbooks

**Measurable Metrics:**
- Business Metrics: Security assessment score before and after implementation
- Technical Metrics: Time to get access to AWS; Number of workloads implemented or migrated; CloudFormation templates that deploy infrastructure security guardrails; Playbooks and Runbooks

## Data Protection: Pillar Level Outcomes

**Customer Business Outcomes:**
- Reduce time required to get started with AWS by leveraging a fully automated and secure solution incorporating AWS best practices
- Increased agility - Ability to enforce organization and account level data protection controls and spin up new environments for end users on-demand

**Customer Technical Outcomes:**
- Enterprise key management strategy
- Data classification strategy and automation
- Documented enterprise encryption and data protection playbooks and runbooks
- Certificate management playbooks and runbooks
- Alignment segregation between AWS accounts to mirror / support the business organizational model.
- Bring your own key decision guide
- Central view / management of AWS accounts and resources.
- Ability to have greater control / insight on security and compliance of items within AWS.
- Define a plan to implement account security aligned with the roadmap for products / applications / services being released by customer.
- Reduced time to implement new account standardization - security baseline based on environment (i.e. Prod vs. Dev/Test)
- Reduced blast radius

**Measurable Metrics:**

Business Metrics:
- Number of workloads or applications migrated
- Ability for business to be agile to business needs (i.e. scale, geo presence, geo regulatory)

Technical Metrics:
- Data classification strategy: Reduction in manual data classification by utilizing automated data classification
- Key management strategy: Ability to encrypt data based off of classification or regulatory/compliance need
- Certificate Management strategy: Defined approach to store public and private certificates
- Secrets Management Strategy: Defined approach to how secrets are stored and accessed based on business and functional needs
- Data at Rest Strategy: Enforce encryption for S3, EBS, RDS and other at-rest mediums
- Data in Motion Strategy: Enforce data transfer across TLS, scope application level encryption needs

Operational Metrics:
- Cloud first playbooks and runbooks
- CloudFormation templates for data protection guardrails, key management, data encryption, etc.
- Automated remediation (i.e. take unencrypted resources to encrypted resources, terminate non-compliant resources based on data classification policy and/or environment)

## Incident Response: Pillar Level Outcomes

**Customer Business Outcomes:**

People outcomes:
- Governance model for SOC implementation and operations
- Defined Roles and Responsibilities for all Stakeholders (RACI)
- Incident Response team dedicated to performing response and investigations
- Incident Response team educated on IR and the IR lifecycle
- Incident Response team educated on core AWS log sources, contents, use cases, and configuration for effective monitoring/alerting
- Incident Response team trained in identifying and responding to possible security incidents within AWS
- Incident Response team trained and tested on IR processes and procedures

Process outcomes:
- Documented GRC, Risk, and Threat Models
- Documented Incident Response Plan framework
- Documented methodologies for responding to specific security alerts/events (GuardDuty Alert playbooks)

**Customer Technical Outcomes:**
- Implementation of Amazon Detective, Amazon GuardDuty, and AWS Security Hub (if applicable) for proactive monitoring, alerting, and response to threats within the environment
- Implementation and configuration of Amazon Athena for log search/analysis (minimum of 90 days of logs searchable)
- Response mechanisms for effective containment (Account, Access Key, Bucket, Instance, Role, and User containment)
- Use of Amazon Detective for investigations

**Measurable Metrics:**
- Attacker Dwell Time (time between initial incident and discovery of incident): Reduced through development and understanding of Risk/Threat models and implementation of proactive detection measures
- Mean Time To Detection (time between initial incident and detection of incident): Reduced through implementation of effective defense-in-depth detection measures
- Mean Time To Response (time between initial alert/discovery of incident and response to alert/incident): Reduced through implementation of training, response processes/procedures, and technology solutions to facilitate swift response
- Mean Time to Recovery (time between initial alert/discovery of incident and return to operations): Reduced through IR staff training for effectively triaging, escalating, and analyzing incidents, as well as technology solutions for effective recovery
- IR Staff Knowledge: Augmented through targeted IR training and hands-on workshops
- Log Access, Search, and Analysis Efficacy: Augmented through targeted IR training, implementation of efficient log search/analysis solution, and development of query framework
