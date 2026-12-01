"""CRA regulatory requirement catalogue.

Primary source: Regulation (EU) 2024/2847 (Cyber Resilience Act), OJ L,
20 November 2024.  EUR-Lex CELEX 32024R2847.

Accuracy rules applied here:

* only obligations that exist in the adopted text are marked
  ``legal_requirement``;
* derived engineering advice is marked ``technical_interpretation``;
* internal suggestions are marked ``internal_recommendation``;
* each entry carries the article/annex reference, the official source URL and
  the date the reference was verified.

Article 10 of the adopted Regulation is "Enhancing skills in a cyber resilient
digital environment" (Chapter I).  Manufacturer product obligations are in
Article 13; the 2022 Commission proposal used different numbering, which is why
some guidance still calls Article 10 the manufacturer obligations article.
"""

from __future__ import annotations

from datetime import date

from app.models.enums import ComplianceCategory

EUR_LEX = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj"
VERIFIED = date(2026, 12, 1)
DOC_VERSION = "Regulation (EU) 2024/2847, OJ L, 20.11.2024"

REQUIREMENTS: list[dict] = [
    {
        "requirement_id": "CRA-ART10-01",
        "reference": "Article 10",
        "title": "Enhancing skills in a cyber resilient digital environment",
        "description": (
            "Article 10 addresses measures to enhance skills and competences in a cyber-resilient "
            "digital environment, including education, training and awareness-raising. It is not a "
            "direct product-level obligation on manufacturers."
        ),
        "applicability": (
            "Ecosystem / Member State level. Tracked for awareness; it does not create a product "
            "evidence obligation for the manufacturer."
        ),
        "required_evidence": [
            "Internal security training records for product teams (internal good practice)",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_10",
        "sort_order": 10,
    },
    {
        "requirement_id": "CRA-ART13-01",
        "reference": "Article 13(1)-(2)",
        "title": "Cybersecurity risk assessment before placing on the market",
        "description": (
            "Manufacturers must ensure that products are designed, developed and produced in "
            "accordance with the essential cybersecurity requirements in Part I of Annex I, and "
            "must carry out a cybersecurity risk assessment and take it into account."
        ),
        "applicability": "All products with digital elements placed on the EU market.",
        "required_evidence": [
            "Documented cybersecurity risk assessment per product",
            "Link between identified risks and implemented security properties",
            "Product security documentation version history",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_13",
        "sort_order": 20,
    },
    {
        "requirement_id": "CRA-ART13-02",
        "reference": "Article 13(7)",
        "title": "Systematic documentation of cybersecurity aspects and vulnerabilities",
        "description": (
            "Manufacturers must systematically document, in proportion to the nature and the "
            "cybersecurity risks, relevant cybersecurity aspects of the product, including "
            "vulnerabilities of which they become aware and relevant information provided by third "
            "parties, and update the cybersecurity risk assessment where applicable."
        ),
        "applicability": "All manufacturers, proportionate to nature and risk.",
        "required_evidence": [
            "Vulnerability register with awareness dates and provenance",
            "Third-party vulnerability information received and how it was handled",
            "Assessment history showing risk assessment updates",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_13",
        "sort_order": 21,
    },
    {
        "requirement_id": "CRA-ART13-03",
        "reference": "Article 13(8), Annex I Part II",
        "title": "Effective vulnerability handling for the support period",
        "description": (
            "Manufacturers must ensure, when placing a product on the market and for the support "
            "period, that vulnerabilities of the product, including its components, are handled "
            "effectively in accordance with the vulnerability handling requirements in Part II of "
            "Annex I."
        ),
        "applicability": "All manufacturers for the declared support period.",
        "required_evidence": [
            "Declared support period",
            "Vulnerability handling process description",
            "Evidence of remediation for identified vulnerabilities",
            "Security update records",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_13",
        "sort_order": 22,
    },
    {
        "requirement_id": "CRA-ART13-04",
        "reference": "Article 13(9)-(10)",
        "title": "Support period and free security updates",
        "description": (
            "Manufacturers must determine the support period and ensure that security updates are "
            "made available free of charge and in a timely manner for that period."
        ),
        "applicability": "All manufacturers.",
        "required_evidence": [
            "Declared support period and its rationale",
            "Security update release records with dates",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_13",
        "sort_order": 23,
    },
    {
        "requirement_id": "CRA-ART13-05",
        "reference": "Article 13(11)-(13)",
        "title": "Coordinated vulnerability disclosure and reporting contact",
        "description": (
            "Manufacturers must put in place and enforce a policy on coordinated vulnerability "
            "disclosure and provide a contact address for reporting vulnerabilities."
        ),
        "applicability": "All manufacturers.",
        "required_evidence": [
            "Published coordinated vulnerability disclosure policy",
            "Published security contact and channel",
            "Records of vulnerability reports received and dispositions",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_13",
        "sort_order": 24,
    },
    {
        "requirement_id": "CRA-ART13-06",
        "reference": "Article 13(15)-(16), Annex II",
        "title": "Technical documentation",
        "description": (
            "Manufacturers must draw up the technical documentation referred to in Annex II and "
            "keep it available for the market surveillance authorities for the required period."
        ),
        "applicability": "All manufacturers.",
        "required_evidence": [
            "Technical documentation set covering design, development and vulnerability handling",
            "SBOM retained as part of the technical documentation",
            "EU declaration of conformity where applicable",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_II",
        "sort_order": 25,
    },
    {
        "requirement_id": "CRA-ART14-01",
        "reference": "Article 14(1)-(2)(a)",
        "title": "Early warning within 24 hours of awareness",
        "description": (
            "A manufacturer must notify any actively exploited vulnerability in its product and any "
            "severe incident impacting the security of the product simultaneously to the CSIRT "
            "designated as coordinator and to ENISA via the single reporting platform, with an early "
            "warning without undue delay and in any event within 24 hours of becoming aware."
        ),
        "applicability": (
            "Applies from 11 September 2026 to products with digital elements, including those "
            "placed on the market before that date."
        ),
        "required_evidence": [
            "Recorded moment of awareness and its source",
            "Submitted early warning and submission timestamp",
            "Basis for determining reportability",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_14",
        "sort_order": 30,
    },
    {
        "requirement_id": "CRA-ART14-02",
        "reference": "Article 14(2)(b)",
        "title": "Vulnerability / incident notification within 72 hours",
        "description": (
            "Following the early warning, the manufacturer must submit a notification without undue "
            "delay and in any event within 72 hours of becoming aware, including a general "
            "description of the vulnerability or incident, its severity and impact, and corrective or "
            "mitigating measures taken or available."
        ),
        "applicability": "Same scope as the early warning.",
        "required_evidence": [
            "Notification document with severity and impact assessment",
            "Corrective and mitigating measures list",
            "Submission timestamp and reference",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_14",
        "sort_order": 31,
    },
    {
        "requirement_id": "CRA-ART14-03",
        "reference": "Article 14(2)(c), 14(3)",
        "title": "Final report - 14 days after a corrective measure / 1 month after notification",
        "description": (
            "For an actively exploited vulnerability, the final report is due no later than 14 days "
            "after a corrective or mitigating measure becomes available. For a severe incident, the "
            "final report is due within one month of the 72-hour notification. The two clocks are "
            "distinct and must not be merged."
        ),
        "applicability": "Reportable events only.",
        "required_evidence": [
            "Final report with root cause and remediation description",
            "Date the corrective or mitigating measure became available",
            "Approval record and submission record",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#art_14",
        "sort_order": 32,
    },
    {
        "requirement_id": "CRA-ANXI-P1-01",
        "reference": "Annex I, Part I, point (1)",
        "title": "Appropriate level of cybersecurity based on risk",
        "description": (
            "Products must be designed, developed and produced so that they ensure an appropriate "
            "level of cybersecurity based on the risks."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": ["Risk-based design documentation", "Security requirements traceability"],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 40,
    },
    {
        "requirement_id": "CRA-ANXI-P1-02",
        "reference": "Annex I, Part I, point (2)(a)-(b)",
        "title": "Secure by default configuration and free timely security updates",
        "description": (
            "Products must be delivered with a secure by default configuration, including the "
            "possibility to reset the product to its original state, and security updates must be "
            "available free of charge and in a timely manner together with advisory messages."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Secure default configuration baseline",
            "Update advisory history",
            "Reset-to-original-state capability evidence",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 41,
    },
    {
        "requirement_id": "CRA-ANXI-P1-03",
        "reference": "Annex I, Part I, point (2)(c)-(d)",
        "title": "Remediable vulnerabilities and authentication controls",
        "description": (
            "Vulnerabilities must be addressable through security updates, and products must protect "
            "against unauthorised access using authentication, identity or access management systems."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Update mechanism documentation",
            "Authentication and access control design evidence",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 42,
    },
    {
        "requirement_id": "CRA-ANXI-P1-04",
        "reference": "Annex I, Part I, point (2)(e)-(f)",
        "title": "Confidentiality and integrity of data; availability and resilience",
        "description": (
            "Products must protect the confidentiality and integrity of data through appropriate "
            "technical means such as encryption, and protect the availability of essential functions "
            "and resilience against denial of service."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Cryptography usage inventory",
            "Availability and resilience test results",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 43,
    },
    {
        "requirement_id": "CRA-ANXI-P1-05",
        "reference": "Annex I, Part I, point (2)(g)-(i)",
        "title": "Limited attack surface and exploitation mitigation",
        "description": (
            "Products must minimise the negative impact on the availability of other devices or "
            "networks, limit attack surfaces including external interfaces, and reduce the impact of "
            "incidents using exploitation mitigation mechanisms."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Interface and attack surface inventory",
            "Mitigation configuration evidence (hardening baseline)",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 44,
    },
    {
        "requirement_id": "CRA-ANXI-P1-06",
        "reference": "Annex I, Part I, point (2)(j)-(m)",
        "title": "Security logging, monitoring and data protection",
        "description": (
            "Products must provide security-related information by recording and monitoring relevant "
            "internal activity, maintain confidentiality, integrity and availability properties, and "
            "protect against unauthorised access to storage media."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Logging and monitoring design evidence",
            "Storage access control evidence",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 45,
    },
    {
        "requirement_id": "CRA-ANXI-P2-01",
        "reference": "Annex I, Part II, point (1)",
        "title": "Identify and document vulnerabilities and components (SBOM)",
        "description": (
            "Manufacturers must identify and document vulnerabilities and components contained in "
            "products, including by drawing up a software bill of materials in a commonly used and "
            "machine-readable format covering at the very least the top-level dependencies."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Machine-readable SBOM (CycloneDX or SPDX) per product version",
            "Component inventory with versions and suppliers",
            "SBOM integrity hash and ingestion timestamp",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 50,
    },
    {
        "requirement_id": "CRA-ANXI-P2-02",
        "reference": "Annex I, Part II, point (2)",
        "title": "Address and remediate vulnerabilities without delay",
        "description": (
            "Manufacturers must address and remediate vulnerabilities without delay, including by "
            "providing security updates."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Vulnerability triage and remediation records",
            "Fix versions and release dates",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 51,
    },
    {
        "requirement_id": "CRA-ANXI-P2-03",
        "reference": "Annex I, Part II, point (3)",
        "title": "Effective and regular security tests and reviews",
        "description": (
            "Manufacturers must apply effective and regular tests and reviews of the security of the "
            "product."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Security test reports and dates",
            "Review records for the product security baseline",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 52,
    },
    {
        "requirement_id": "CRA-ANXI-P2-04",
        "reference": "Annex I, Part II, point (4)",
        "title": "Public disclosure of fixed vulnerabilities",
        "description": (
            "Once a security update is available, manufacturers must publicly disclose information "
            "about fixed vulnerabilities, including a description, product identification, impacts, "
            "severity and remediation guidance."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Security advisory publications with dates",
            "Severity and impact information per fixed vulnerability",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 53,
    },
    {
        "requirement_id": "CRA-ANXI-P2-05",
        "reference": "Annex I, Part II, point (5)",
        "title": "Coordinated vulnerability disclosure policy",
        "description": (
            "Manufacturers must put in place and enforce a policy on coordinated vulnerability "
            "disclosure."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": ["Published CVD policy and enforcement records"],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 54,
    },
    {
        "requirement_id": "CRA-ANXI-P2-06",
        "reference": "Annex I, Part II, point (6)",
        "title": "Facilitate vulnerability information sharing (security contact)",
        "description": (
            "Manufacturers must take measures to facilitate the sharing of information about "
            "potential vulnerabilities in their product and in third-party components, including by "
            "providing a contact address for vulnerability reports."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Published security contact",
            "Inbound vulnerability report register",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 55,
    },
    {
        "requirement_id": "CRA-ANXI-P2-07",
        "reference": "Annex I, Part II, point (7)",
        "title": "Secure distribution of updates",
        "description": (
            "Manufacturers must provide for mechanisms to securely distribute updates for products "
            "to ensure that vulnerabilities are fixed or mitigated in a timely manner."
        ),
        "applicability": "All products with digital elements.",
        "required_evidence": [
            "Update distribution mechanism documentation",
            "Update signing and verification evidence",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 56,
    },
    {
        "requirement_id": "CRA-ANXII-01",
        "reference": "Annex II",
        "title": "Contents of the technical documentation",
        "description": (
            "Annex II sets out the technical documentation: a general description of the product, "
            "design and development information, the cybersecurity risk assessment, the SBOM, "
            "applied standards, and records demonstrating conformity with the essential requirements."
        ),
        "applicability": "All manufacturers.",
        "required_evidence": [
            "Technical documentation index",
            "Risk assessment document",
            "SBOM",
            "Standards applied list",
        ],
        "category": ComplianceCategory.LEGAL_REQUIREMENT,
        "source_url": f"{EUR_LEX}#anx_II",
        "sort_order": 60,
    },
    {
        "requirement_id": "CRA-INTERP-01",
        "reference": "Internal interpretation",
        "title": "SBOM freshness and coverage as evidence quality",
        "description": (
            "Internal recommendation: an SBOM is only strong evidence if it is reproducible, covers "
            "transitive dependencies and is refreshed for every release. This is a CRA Compass "
            "interpretation of how to demonstrate Annex I Part II point (1) in practice."
        ),
        "applicability": "Internal engineering recommendation.",
        "required_evidence": [
            "SBOM generated in CI for every release",
            "SBOM generation tool and version recorded",
        ],
        "category": ComplianceCategory.INTERNAL_RECOMMENDATION,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 70,
    },
    {
        "requirement_id": "CRA-INTERP-02",
        "reference": "Internal interpretation",
        "title": "Reachability evidence strengthens exploitability decisions",
        "description": (
            "Internal recommendation: record whether vulnerable functionality is reachable (static "
            "call-path or runtime evidence) so that VEX not-affected statements rest on demonstrable "
            "evidence rather than on dependency presence alone."
        ),
        "applicability": "Internal engineering recommendation.",
        "required_evidence": [
            "Reachability analysis output or documented manual review",
        ],
        "category": ComplianceCategory.TECHNICAL_INTERPRETATION,
        "source_url": f"{EUR_LEX}#anx_I",
        "sort_order": 71,
    },
]


def seed_requirements(db) -> int:
    """Insert or update the catalogue.  Returns the number of rows written."""
    from sqlalchemy import select

    from app.models.compliance import ComplianceRequirement

    written = 0
    for entry in REQUIREMENTS:
        existing = db.execute(
            select(ComplianceRequirement).where(
                ComplianceRequirement.requirement_id == entry["requirement_id"]
            )
        ).scalar_one_or_none()
        payload = {
            "reference": entry["reference"],
            "title": entry["title"],
            "description": entry["description"],
            "applicability": entry["applicability"],
            "required_evidence": entry["required_evidence"],
            "category": entry["category"],
            "source_reference": DOC_VERSION,
            "source_url": entry["source_url"],
            "document_version": DOC_VERSION,
            "last_verified_at": VERIFIED,
            "sort_order": entry["sort_order"],
        }
        if existing is None:
            db.add(ComplianceRequirement(requirement_id=entry["requirement_id"], **payload))
        else:
            for key, value in payload.items():
                setattr(existing, key, value)
        written += 1
    db.flush()
    return written
