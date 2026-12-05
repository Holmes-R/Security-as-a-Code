"""Versioned compliance references and independent assessment semantics."""
from datetime import UTC, datetime
from hashlib import sha256

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .catalog import CATALOG

REFERENCES = {
    'SOC 2': ('AICPA', '2017 Trust Services Criteria', 'https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services'),
    'ISO 27001': ('ISO', 'ISO/IEC 27001:2022', 'https://www.iso.org/standard/27001'),
    'NIST CSF': ('NIST', 'CSF 2.0', 'https://www.nist.gov/cyberframework'),
    'PCI DSS': ('PCI SSC', 'PCI DSS v4.0.1', 'https://www.pcisecuritystandards.org/document_library'),
    'OWASP ASVS': ('OWASP', 'ASVS 4.0.3', 'https://owasp.org/www-project-application-security-verification-standard/'),
}


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Framework(Strict):
    key: str = Field(pattern=r'^[A-Za-z0-9_.-]{1,80}$')
    title: str = Field(min_length=1, max_length=200)
    publisher: str = Field(min_length=1, max_length=200)
    edition: str = Field(min_length=1, max_length=100)
    reference_url: str = Field(pattern=r'^https://', max_length=500)
    license_note: str = Field(min_length=1, max_length=500)


class Requirement(Strict):
    domain: str = Field(min_length=1, max_length=100)
    reference: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    source_url: str = Field(pattern=r'^https://', max_length=500)


class Mapping(Strict):
    requirement_id: str
    control_id: str
    application_id: str
    policy_id: str | None = None
    coverage: str
    justification: str = Field(default='', max_length=2000)
    owner: str = Field(min_length=1, max_length=200)
    review_due: datetime | None = None

    @model_validator(mode='after')
    def check(self):
        if self.control_id not in CATALOG or self.coverage not in {'full','partial','manual','inherited','not_applicable'}:
            raise ValueError('unsupported control or coverage')
        if self.coverage in {'partial','manual','not_applicable'} and not self.justification.strip():
            raise ValueError('justification required')
        return self


class EvidenceInput(Strict):
    application_id: str
    control_id: str
    title: str = Field(min_length=1,max_length=200)
    owner: str = Field(min_length=1,max_length=200)
    collected_at: datetime
    expires_at: datetime
    retention_until: datetime
    kind: str
    content: str | None = Field(default=None,max_length=1000000)
    run_id: str | None = None
    document_name: str | None = Field(default=None,max_length=200)

    @model_validator(mode='after')
    def check(self):
        if self.control_id not in CATALOG or self.kind not in {'automated','manual','document'}:
            raise ValueError('invalid evidence kind/control')
        if self.kind == 'automated' and (self.content is not None or not self.run_id):
            raise ValueError('automated evidence requires a saved run')
        if self.kind != 'automated' and (not self.content or self.run_id):
            raise ValueError('manual evidence requires content')
        if self.collected_at.tzinfo is None or self.expires_at.tzinfo is None or self.retention_until.tzinfo is None or not self.collected_at < self.expires_at <= self.retention_until:
            raise ValueError('invalid evidence dates')
        return self


class AssessmentInput(Strict):
    requirement_id: str
    application_id: str
    evidence_ids: list[str] = Field(default_factory=list,max_length=100)
    judgment: str
    comment: str = Field(min_length=1,max_length=2000)
    review_due: datetime | None = None

    @model_validator(mode='after')
    def check(self):
        if self.judgment not in {'satisfied','partially_satisfied','unsatisfied','unknown','not_applicable','pending_review'}:
            raise ValueError('invalid judgment')
        return self


def outcome(judgment, evidence, now):
    """Review judgment is retained; expired evidence is a separate effective outcome."""
    if judgment == 'not_applicable':
        return judgment
    if not evidence:
        return 'unknown'
    if any(e['expires_at'] <= now for e in evidence):
        return 'evidence_expired'
    if any(e['status'] != 'approved' for e in evidence):
        return 'pending_review'
    return judgment


def coverage(rows):
    denominator = len(rows)
    counts = {k:sum(r['outcome']==k for r in rows) for k in ('satisfied','partially_satisfied','unsatisfied','unknown','not_applicable','pending_review','evidence_expired')}
    applicable = denominator-counts['not_applicable']
    return {'total_requirements':denominator,'applicable_requirements':applicable,'satisfied':counts['satisfied'],'coverage_percent':round(100*counts['satisfied']/applicable,2) if applicable else None,'counts':counts,'certification_status':'not_determined'}


def digest(data):
    return sha256(data).hexdigest()


def utcnow():
    return datetime.now(UTC)
