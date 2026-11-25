Source: https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/introduction.html

# AWS Security Reference Architecture (AWS SRA) – perimeter security

*Avik Mukherjee, Amazon Web Services*

|  |
| --- |
| Influence the future of the AWS Security Reference Architecture (AWS SRA) by taking a [short survey](https://amazonmr.au1.qualtrics.com/jfe/form/SV_e3XI1t37KMHU2ua). |

This guidance provides architectural patterns for building a secure perimeter on AWS. This is an extension of the [AWS SRA – Core Architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/) guide. It dives deep into AWS perimeter services and how they fit into the core security architecture defined by the AWS SRA.

In the context of this guidance, a *perimeter* is defined as the boundary where your applications connect to the internet. The security of the perimeter includes secure content delivery, application-layer protection, and distributed denial of service (DDoS) mitigation. AWS perimeter services include Amazon CloudFront, AWS WAF, AWS Shield, Amazon Route 53, and AWS Global Accelerator. These services are designed to provide secure, low-latency, high-performance access to AWS resources and content delivery. You can use these perimeter services with other security services such as Amazon GuardDuty and AWS Firewall Manager to help build a secure perimeter for your applications.

Multiple architecture patterns for perimeter security are available to support different organizational needs. This section focuses on two common patterns: deploying perimeter services in a central (Network) account, and deploying some of the perimeter services into individual workload (Application) accounts. The section covers the benefits of both architectures and their key considerations.

In this guide:

* [About the AWS SRA library](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/about-sra-library.html)
* [Deploying perimeter services in a single Network account](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/perimeter-single-account.html)
* [Deploying perimeter services in individual Application accounts](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/perimeter-individual-account.html)
* [Additional AWS services for perimeter security](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/perimeter-additional-services.html)
* [Contributors](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/contributors.html)
* [Document history](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/doc-history.html)

## Attachments

To access additional content that is associated with this document, download and unzip the following file:

[attachment.zip](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture-perimeter-security/samples/attachment.zip)
