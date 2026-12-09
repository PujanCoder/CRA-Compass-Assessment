"""CRA scope screening and Annex classification.

Everything here is derived from the text of Regulation (EU) 2024/2847 fetched
from EUR-Lex: Article 2 (scope and exclusions), Annex III (important products,
classes I and II), Annex IV (critical products) and Article 32 (conformity
assessment procedures).  Category names are transcribed verbatim; the engine
only ever produces a *preliminary* reading that a named human must approve.

Design rule: this module must not invent obligations.  When a fact is missing
the engine says so and lowers its confidence instead of guessing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.compliance import CraProductCategory
from app.models.enums import Confidence, ConformityRoute, CraApplicability, CraClassification

SOURCE_URL = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng"
DOCUMENT_VERSION = "Regulation (EU) 2024/2847 (OJ L, 10.12.2024)"
VERIFIED_AT = date(2026, 12, 1)

# (code, annex, class, item, verbatim name, keywords used only to *suggest*)
_CATEGORY_ROWS: list[tuple[str, str, str | None, int, str, list[str]]] = [
    (
        "annex3.i.1",
        "III",
        "I",
        1,
        "Identity management systems and privileged access management software and hardware, "
        "including authentication and access control readers, including biometric readers",
        ["identity", "iam", "access management", "privileged access", "sso", "single sign-on",
         "authentication", "biometric", "access control"],
    ),
    ("annex3.i.2", "III", "I", 2, "Standalone and embedded browsers", ["browser"]),
    ("annex3.i.3", "III", "I", 3, "Password managers", ["password manager", "credential manager"]),
    (
        "annex3.i.4",
        "III",
        "I",
        4,
        "Software that searches for, removes, or quarantines malicious software",
        ["antivirus", "anti-virus", "antimalware", "anti-malware", "malware", "edr"],
    ),
    (
        "annex3.i.5",
        "III",
        "I",
        5,
        "Products with digital elements with the function of virtual private network (VPN)",
        ["vpn", "virtual private network"],
    ),
    ("annex3.i.6", "III", "I", 6, "Network management systems", ["network management", "netops"]),
    (
        "annex3.i.7",
        "III",
        "I",
        7,
        "Security information and event management (SIEM) systems",
        ["siem", "security information and event"],
    ),
    ("annex3.i.8", "III", "I", 8, "Boot managers", ["boot manager", "bootloader"]),
    (
        "annex3.i.9",
        "III",
        "I",
        9,
        "Public key infrastructure and digital certificate issuance software",
        ["public key infrastructure", "pki", "certificate authority", "certificate issuance"],
    ),
    (
        "annex3.i.10",
        "III",
        "I",
        10,
        "Physical and virtual network interfaces",
        ["network interface", "nic", "virtual switch"],
    ),
    ("annex3.i.11", "III", "I", 11, "Operating systems", ["operating system", "os", "firmware"]),
    (
        "annex3.i.12",
        "III",
        "I",
        12,
        "Routers, modems intended for the connection to the internet, and switches",
        ["router", "modem", "switch"],
    ),
    (
        "annex3.i.13",
        "III",
        "I",
        13,
        "Microprocessors with security-related functionalities",
        ["microprocessor"],
    ),
    (
        "annex3.i.14",
        "III",
        "I",
        14,
        "Microcontrollers with security-related functionalities",
        ["microcontroller"],
    ),
    (
        "annex3.i.15",
        "III",
        "I",
        15,
        "Application specific integrated circuits (ASIC) and field-programmable gate arrays (FPGA) "
        "with security-related functionalities",
        ["asic", "fpga"],
    ),
    (
        "annex3.i.16",
        "III",
        "I",
        16,
        "Smart home general purpose virtual assistants",
        ["smart home assistant", "voice assistant"],
    ),
    (
        "annex3.i.17",
        "III",
        "I",
        17,
        "Smart home products with security functionalities, including smart door locks, security "
        "cameras, baby monitoring systems and alarm systems",
        ["smart home", "door lock", "security camera", "baby monitor", "alarm system"],
    ),
    (
        "annex3.i.18",
        "III",
        "I",
        18,
        "Internet connected toys covered by Directive 2009/48/EC of the European Parliament and of "
        "the Council that have social interactive features (e.g. speaking or filming) or that have "
        "location tracking features",
        ["connected toy", "smart toy"],
    ),
    (
        "annex3.i.19",
        "III",
        "I",
        19,
        "Personal wearable products to be worn or placed on a human body that have a health "
        "monitoring (such as tracking) purpose and to which Regulation (EU) 2017/745 or "
        "Regulation (EU) No 2017/746 do not apply, or personal wearable products that are intended "
        "for the use by and for children",
        ["wearable", "fitness tracker", "smartwatch"],
    ),
    (
        "annex3.ii.1",
        "III",
        "II",
        1,
        "Hypervisors and container runtime systems that support virtualised execution of operating "
        "systems and similar environments",
        ["hypervisor", "container runtime", "container engine"],
    ),
    (
        "annex3.ii.2",
        "III",
        "II",
        2,
        "Firewalls, intrusion detection and prevention systems",
        ["firewall", "intrusion detection", "intrusion prevention", "ids", "ips"],
    ),
    (
        "annex3.ii.3",
        "III",
        "II",
        3,
        "Tamper-resistant microprocessors",
        ["tamper-resistant microprocessor", "secure element microprocessor"],
    ),
    (
        "annex3.ii.4",
        "III",
        "II",
        4,
        "Tamper-resistant microcontrollers",
        ["tamper-resistant microcontroller", "secure microcontroller"],
    ),
    (
        "annex4.1",
        "IV",
        None,
        1,
        "Hardware Devices with Security Boxes",
        ["security box", "hardware security module", "hsm"],
    ),
    (
        "annex4.2",
        "IV",
        None,
        2,
        "Smart meter gateways within smart metering systems as defined in Article 2, point (23) of "
        "Directive (EU) 2019/944 of the European Parliament and of the Council and other devices "
        "for advanced security purposes, including for secure cryptoprocessing",
        ["smart meter gateway", "cryptoprocessing"],
    ),
    (
        "annex4.3",
        "IV",
        None,
        3,
        "Smartcards or similar devices, including secure elements",
        ["smartcard", "smart card", "secure element"],
    ),
]


def seed_categories(db: Session) -> int:
    """Insert missing Annex III/IV categories.  Idempotent."""
    existing = {code for code in db.scalars(select(CraProductCategory.code))}
    added = 0
    for code, annex, annex_class, item, name, keywords in _CATEGORY_ROWS:
        if code in existing:
            continue
        db.add(
            CraProductCategory(
                code=code,
                annex=annex,
                annex_class=annex_class,
                item_number=item,
                name=name,
                keywords=keywords,
                source_url=SOURCE_URL,
                document_version=DOCUMENT_VERSION,
                last_verified_at=VERIFIED_AT,
            )
        )
        added += 1
    if added:
        db.flush()
    return added


@dataclass(frozen=True)
class Facts:
    """Manufacturer-declared inputs.  Nothing here is inferred."""

    economic_operator_role: str = "manufacturer"
    product_nature: str = "software"
    has_data_connection: bool = True
    placed_on_eu_market: bool = True
    commercial_activity: bool = True
    remote_data_processing: bool = False
    foss_not_monetised: bool = False
    excluded_mdr: bool = False
    excluded_ivdr: bool = False
    excluded_vehicles: bool = False
    excluded_aviation: bool = False
    excluded_marine: bool = False
    excluded_spare_parts: bool = False
    excluded_national_security: bool = False
    harmonised_standards_applied: bool | None = None
    foss_documentation_public: bool = False


@dataclass
class Evaluation:
    applicability: CraApplicability
    classification: CraClassification
    conformity_route: ConformityRoute
    confidence: Confidence
    reasoning: list[dict] = field(default_factory=list)
    open_questions: list[str] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)

    def note(self, rule: str, citation: str, outcome: str, detail: str) -> None:
        self.reasoning.append(
            {"rule": rule, "citation": citation, "outcome": outcome, "detail": detail}
        )


_EXCLUSIONS = (
    ("excluded_mdr", "Regulation (EU) 2017/745 (medical devices)"),
    ("excluded_ivdr", "Regulation (EU) 2017/746 (in vitro diagnostic medical devices)"),
    ("excluded_vehicles", "Regulation (EU) 2019/2144 (vehicle type-approval)"),
    ("excluded_aviation", "certification under Regulation (EU) 2018/1139"),
    ("excluded_marine", "Directive 2014/90/EU (marine equipment)"),
    ("excluded_spare_parts", "spare parts replacing identical components"),
    ("excluded_national_security", "national security, defence or classified information"),
)


def _route_for(
    classification: CraClassification, facts: Facts, evaluation: Evaluation
) -> ConformityRoute:
    if classification is CraClassification.CRITICAL:
        evaluation.note(
            "conformity.route",
            "Article 32(4)",
            "certification_scheme",
            "Critical products listed in Annex IV demonstrate conformity through a European "
            "cybersecurity certification scheme under Article 8(1); where the conditions of "
            "Article 8(1) are not met, the Article 32(3) procedures apply. Availability of a "
            "scheme must be confirmed.",
        )
        return ConformityRoute.CERTIFICATION_SCHEME

    if classification is CraClassification.IMPORTANT_CLASS_II:
        evaluation.note(
            "conformity.route",
            "Article 32(3)",
            "eu_type_examination",
            "Class II important products use EU-type examination (module B) followed by internal "
            "production control (module C), full quality assurance (module H), or a European "
            "cybersecurity certification scheme at assurance level at least 'substantial'.",
        )
        if facts.foss_documentation_public:
            evaluation.open_questions.append(
                "Article 32(5) lets free and open-source products in Annex III categories use the "
                "Article 32(1) procedures when the Article 31 technical documentation is public at "
                "the time of placing on the market. Confirm with legal counsel whether that "
                "applies here before planning for EU-type examination."
            )
        return ConformityRoute.EU_TYPE_EXAMINATION

    if classification is CraClassification.IMPORTANT_CLASS_I:
        if facts.foss_documentation_public and facts.economic_operator_role == "manufacturer":
            evaluation.note(
                "conformity.route",
                "Article 32(5)",
                "internal_control",
                "A free and open-source product in an Annex III category may use the Article 32(1) "
                "procedures when the technical documentation referred to in Article 31 is made "
                "public at the time of placing on the market.",
            )
            return ConformityRoute.INTERNAL_CONTROL
        if facts.harmonised_standards_applied is True:
            evaluation.note(
                "conformity.route",
                "Article 32(1)-(2)",
                "internal_control",
                "Harmonised standards, common specifications or a certification scheme were applied, "
                "so the Article 32(1) procedures are available for the essential requirements covered "
                "by them.",
            )
            return ConformityRoute.INTERNAL_CONTROL
        evaluation.note(
            "conformity.route",
            "Article 32(2)",
            "eu_type_examination",
            "For class I important products, where harmonised standards, common specifications or a "
            "certification scheme were not applied (in full), the product and processes must go "
            "through EU-type examination (module B + C) or full quality assurance (module H).",
        )
        if facts.harmonised_standards_applied is None:
            evaluation.missing_information.append(
                "Whether harmonised standards, common specifications or a certification scheme were "
                "applied determines the Article 32(2) route for a class I important product."
            )
        return ConformityRoute.EU_TYPE_EXAMINATION

    if classification is CraClassification.NEEDS_REVIEW:
        evaluation.note(
            "conformity.route",
            "Article 32",
            "undetermined",
            "The classification is not settled, so no conformity assessment procedure is proposed.",
        )
        return ConformityRoute.UNDETERMINED

    evaluation.note(
        "conformity.route",
        "Article 32(1)",
        "internal_control",
        "Products that are not important or critical may use the internal control procedure "
        "(module A) set out in Annex VIII, or any other Article 32(1) procedure.",
    )
    return ConformityRoute.INTERNAL_CONTROL


def evaluate(
    facts: Facts,
    category: CraProductCategory | None,
    *,
    declared_category_text: str | None = None,
    candidate_categories: list[CraProductCategory] | None = None,
) -> Evaluation:
    """Screen a product against Article 2 and classify it against Annex III/IV."""
    evaluation = Evaluation(
        applicability=CraApplicability.NEEDS_REVIEW,
        classification=CraClassification.NEEDS_REVIEW,
        conformity_route=ConformityRoute.UNDETERMINED,
        confidence=Confidence.LOW,
    )

    for attribute, label in _EXCLUSIONS:
        if getattr(facts, attribute):
            evaluation.applicability = CraApplicability.OUT_OF_SCOPE
            evaluation.classification = CraClassification.DEFAULT
            evaluation.conformity_route = ConformityRoute.NOT_APPLICABLE
            evaluation.confidence = Confidence.HIGH
            evaluation.note(
                "scope.exclusion",
                "Article 2",
                "out_of_scope",
                f"The product was declared to fall under {label}, which the Regulation excludes "
                "from its scope.",
            )
            evaluation.open_questions.append(
                "Confirm the exclusion with the legal team; an exclusion applies to the whole "
                "product, not to a component of it."
            )
            return evaluation

    if not facts.placed_on_eu_market:
        evaluation.applicability = CraApplicability.OUT_OF_SCOPE
        evaluation.classification = CraClassification.DEFAULT
        evaluation.conformity_route = ConformityRoute.NOT_APPLICABLE
        evaluation.confidence = Confidence.HIGH
        evaluation.note(
            "scope.market",
            "Article 2(1), Article 3 'making available on the market'",
            "out_of_scope",
            "The Regulation applies to products made available on the Union market. The product was "
            "declared as not placed on the EU market.",
        )
        evaluation.open_questions.append(
            "Re-assess if the product becomes available to customers in the Union, including through "
            "distribution or remote supply."
        )
        return evaluation

    if facts.foss_not_monetised and not facts.commercial_activity:
        evaluation.applicability = CraApplicability.OUT_OF_SCOPE
        evaluation.classification = CraClassification.DEFAULT
        evaluation.conformity_route = ConformityRoute.NOT_APPLICABLE
        evaluation.confidence = Confidence.MEDIUM
        evaluation.note(
            "scope.commercial_activity",
            "Article 2(1), recital 18, Article 24",
            "out_of_scope",
            "Free and open-source software that is not monetised and not supplied in the course of a "
            "commercial activity is not a commercial activity for the purposes of the Regulation. "
            "Open-source software stewards are subject to a separate light-touch regime under "
            "Article 24.",
        )
        evaluation.open_questions.append(
            "If the project is monetised (paid support, hosted service, donations above cost) the "
            "screening must be repeated."
        )
        return evaluation

    if not facts.has_data_connection and not facts.remote_data_processing:
        evaluation.applicability = CraApplicability.OUT_OF_SCOPE
        evaluation.classification = CraClassification.DEFAULT
        evaluation.conformity_route = ConformityRoute.NOT_APPLICABLE
        evaluation.confidence = Confidence.HIGH
        evaluation.note(
            "scope.connection",
            "Article 2(1)",
            "out_of_scope",
            "The Regulation applies to products whose intended purpose or reasonably foreseeable use "
            "includes a direct or indirect logical or physical data connection to a device or network.",
        )
        return evaluation

    evaluation.applicability = CraApplicability.IN_SCOPE
    evaluation.note(
        "scope.connection",
        "Article 2(1)",
        "in_scope",
        "The product has a data connection (or remote data processing) and is placed on the EU "
        "market, so it falls within the scope of the Regulation.",
    )

    role = facts.economic_operator_role
    if role == "manufacturer":
        evaluation.note(
            "operator.role",
            "Article 13, Article 14",
            "manufacturer_obligations",
            "As manufacturer, the organisation carries the obligations in Articles 13 and 14, "
            "including the reporting duties of Article 14.",
        )
    elif role in {"importer", "distributor"}:
        evaluation.note(
            "operator.role",
            "Article 17, Article 18",
            "importer_distributor_obligations",
            "Importers and distributors have the obligations of Articles 17 and 18; the manufacturer "
            "remains responsible for conformity. Verify who is the manufacturer of record.",
        )
        evaluation.open_questions.append(
            "Confirm the manufacturer of record for this product; Article 14 reporting rests with the "
            "manufacturer."
        )
    elif role == "oss_steward":
        evaluation.note(
            "operator.role",
            "Article 24",
            "oss_steward_obligations",
            "Open-source software stewards have a light-touch regime under Article 24 and are not "
            "subject to the manufacturer obligations in Article 13 or the reporting duty in "
            "Article 14 in the same way.",
        )
        evaluation.open_questions.append(
            "Confirm the steward role against Article 24 and the Commission guidance before relying "
            "on it."
        )
    else:
        evaluation.note(
            "operator.role",
            "Chapter II",
            "unknown_role",
            f"Role '{role}' is not a role recognised by the Regulation; obligations were not mapped.",
        )
        evaluation.confidence = Confidence.LOW

    if category is not None:
        if category.annex == "IV":
            evaluation.classification = CraClassification.CRITICAL
        elif category.annex == "III" and category.annex_class == "II":
            evaluation.classification = CraClassification.IMPORTANT_CLASS_II
        elif category.annex == "III":
            evaluation.classification = CraClassification.IMPORTANT_CLASS_I
        else:
            evaluation.classification = CraClassification.DEFAULT
        evaluation.confidence = Confidence.HIGH
        annex_label = f"Annex {category.annex}"
        if category.annex_class:
            annex_label += f", class {category.annex_class}"
        evaluation.note(
            "classification.category",
            f"{annex_label}, item {category.item_number}",
            evaluation.classification.value,
            f"The declared core functionality matches '{category.name}'.",
        )
        if category.annex == "IV":
            evaluation.open_questions.append(
                "Annex IV products require a European cybersecurity certification scheme or the "
                "Article 32(3) procedures; confirm which scheme is available for this product."
            )
    else:
        evaluation.classification = CraClassification.DEFAULT
        evaluation.confidence = Confidence.MEDIUM
        evaluation.note(
            "classification.default",
            "Article 6, Article 7, Annex III, Annex IV",
            "default",
            "No Annex III or Annex IV category was declared. Products outside those annexes are "
            "subject to the default regime; the classification depends on the core functionality, "
            "not on components embedded in the product.",
        )
        evaluation.missing_information.append(
            "Declare the product's core functionality and check it against Annex III and Annex IV."
        )
        suggestions = _suggest(declared_category_text, candidate_categories or [])
        if suggestions:
            evaluation.classification = CraClassification.NEEDS_REVIEW
            evaluation.confidence = Confidence.LOW
            evaluation.note(
                "classification.suggestion",
                "Annex III, Annex IV",
                "needs_review",
                "The declared category text resembles the following annex categories, which were "
                "not selected: "
                + "; ".join(f"{item.name} (Annex {item.annex})" for item in suggestions)
                + ". A human must decide whether the core functionality matches.",
            )
            evaluation.open_questions.append(
                "Decide whether the product's core functionality falls into a suggested Annex III or "
                "Annex IV category, or record why it does not."
            )

    evaluation.conformity_route = _route_for(evaluation.classification, facts, evaluation)
    return evaluation


def _suggest(text: str | None, categories: list[CraProductCategory]) -> list[CraProductCategory]:
    if not text:
        return []
    haystack = text.lower()
    matches = []
    for category in categories:
        for keyword in category.keywords or []:
            if keyword and keyword in haystack:
                matches.append(category)
                break
    return matches[:3]
