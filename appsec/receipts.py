"""Pinned decision receipts; archived v1/v2 evaluators are never modified."""
import copy

from . import policy_management as pm
from .core import InputError, canonical, digest
from .milestone2 import instant

VERSION = 'appsec-receipt-1'


def verify_policy(bundle, pin):
    if digest(canonical(bundle)) != pin:
        raise InputError('receipt.policy_pin: mismatch')
    if bundle.get('version') == 2:
        if set(bundle) != {'version', 'policy_bundle', 'max_age_seconds'}:
            raise InputError('receipt.policy_bundle: invalid fields')
        ages = bundle['max_age_seconds']
        inner = bundle['policy_bundle']
        pm.verify_bundle(inner, digest(canonical(inner)))
        if not isinstance(ages, dict) or any(cid not in inner['resolved']['effective']['policy']['controls'] or type(age) is not int or age < 0 for cid, age in ages.items()):
            raise InputError('receipt.max_age_seconds: invalid requirement')
        return inner, ages
    return pm.verify_bundle(bundle, pin), {}


def create(source, bundle, pin, at, approvals=None):
    # This boundary validates and allowlists the source, including actual replay.
    from .run_contract import validate_run
    if source.get('version') != 2:
        raise InputError('receipt.source_run: version 2 required')
    validate_run(source)
    inner, ages = verify_policy(bundle, pin)
    snapshot = approvals if approvals is not None else source['exceptions']
    evidence = copy.deepcopy(source['evidence'])
    age = (instant(at) - instant(source['evaluated_at'])).total_seconds()
    stale = {cid for cid, maximum in ages.items() if age < 0 or age > maximum}
    for cid in stale:
        evidence[cid] = None
    decision = pm.evaluate(inner['resolved'], source['target'], evidence, snapshot, at)
    for result in decision['results']:
        if result['control_id'] in stale:
            result['reason'] = 'evidence timestamp is in the future' if age < 0 else 'evidence stale: trusted maximum age exceeded'
    result = copy.deepcopy(source)
    result.update(version=3, evaluated_at=at, effective=inner['resolved']['effective'], exceptions=snapshot, decision=decision)
    result['receipt'] = {
        'version': 1, 'policy_pin': pin, 'policy_bundle': bundle,
        'evaluator': VERSION, 'legacy_evaluator': source['bundle_version'],
        'target': source['target'], 'context': inner['context'],
        'scope': {cid: control['scope'] for cid, control in inner['resolved']['effective']['policy']['controls'].items()},
        'evidence_refs': {cid: digest(canonical(e)) for cid, e in source['evidence'].items()},
        'evidence_observed_at': source['evaluated_at'], 'source_run': source,
    }
    return result


def replay(receipt, pin=None, commit=None):
    try:
        metadata = receipt['receipt']
        if pin is not None and metadata['policy_pin'] != pin:
            raise InputError('receipt.policy_pin: wrong trusted pin')
        if commit is not None and receipt['target']['commit'] != commit:
            raise InputError('receipt.commit: wrong commit')
        expected = create(metadata['source_run'], metadata['policy_bundle'], metadata['policy_pin'], receipt['evaluated_at'], receipt['exceptions'])
        # Hosted history replaces only the outer ID with a repository-scoped UUID.
        expected['run_id'] = receipt['run_id']
        if expected != receipt:
            raise InputError('receipt: content or decision mismatch')
        return expected['decision']
    except (KeyError, TypeError, ValueError):
        raise InputError('receipt: invalid contract') from None
