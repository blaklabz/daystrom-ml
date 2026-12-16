"""Conservative backup outcome evidence; zero errors alone never proves success."""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class BackupEvidence:
    state: str  # failure, success, ambiguous, unrelated
    reason: str


_COUNT = re.compile(r'\b(?:errors?|failures?)\s*[:=]\s*(\d+)\b|\b(\d+)\s+(?:errors?|failures?)\b', re.I)
_ZERO = re.compile(r'\b(?:errors?|failures?)\s*[:=]\s*0+\b|\b0+\s+(?:errors?|failures?)\b|\b(?:no|zero|without)\s+(?:backup\s+)?(?:errors?|failures?)\b', re.I)
_SUCCESS = re.compile(r'\b(?:backup|vzdump)\b[^\n]{0,500}\b(?:completed|finished)\s+successfully\b', re.I)


def backup_evidence(text, record=None):
    """Only classify outcomes in a backup/vzdump context, not arbitrary errors.

    Explicit failure wins over success wording (e.g. a failed retry following a
    successful step). Missing, conditional and zero-error-only evidence cannot
    recover an earlier task. No schedule, host health or backup validity inferred.
    """
    record = record or {}
    text = str(text)[:16000]
    if not re.search(r'\b(?:backup|vzdump)\b', text, re.I):
        return BackupEvidence('unrelated', 'no_backup_context')
    if re.search(r'^\s*(?:example|documentation|sample|quoted)\s*:', text, re.I) or re.match(r'^\s*["\']', text):
        return BackupEvidence('ambiguous', 'quoted_or_example')
    # Match the structured outcome of a backup operation, never HTTP status codes.
    status = record.get('status')
    status = status.strip().lower() if isinstance(status, str) else None
    if status in ('failed', 'failure', 'error', 'aborted'):
        return BackupEvidence('failure', 'explicit_status')
    invalid_diagnostic = False
    for field in ('exit_code', 'error_count', 'errors'):
        value = record.get(field)
        if type(value) is int and (value != 0 if field == 'exit_code' else value > 0):
            return BackupEvidence('failure', 'nonzero_'+field)
        if field in record and (type(value) is not int or field != 'exit_code' and value < 0):
            invalid_diagnostic = True
    if any(any(c != '0' for c in (a or b)) for a, b in _COUNT.findall(text)):
        return BackupEvidence('failure', 'nonzero_error_count')
    if re.search(r'\b(?:did not|could not|not|never)\s+(?:complete|finish|completed|finished)\s+successfully\b', text, re.I):
        return BackupEvidence('failure', 'explicit_unsuccessful_completion')
    cleaned = _ZERO.sub(' ', text)
    # Remove absent/unknown diagnostic counts before interpreting error words.
    cleaned = re.sub(r'\b(?:errors?|failures?)(?:\s+count)?\s*[:=]\s*(?:unknown|n/a|none|null|-\d+)\b', ' ', cleaned, flags=re.I)
    failure = re.search(r'\b(?:failed|failure|aborted|unsuccessful)\b|\b(?:TASK\s+)?ERROR\s*:\s*\S|\b(?:backup|vzdump)\s+(?:job\s+)?errors?\b|\b(?:encountered|reported|with)\s+(?:an?\s+)?errors?\b', cleaned, re.I)
    if failure:
        # Qualify the claim itself, not a later cause such as 'could not open'.
        prefix = cleaned[:failure.end()]
        suffix = cleaned[failure.end():]
        uncertain = re.search(r'\b(?:if|may|might|could|would|whether|unknown|unconfirmed)\b', prefix, re.I) or re.match(
            r'\s+(?:(?:count|is|was)\s+)?(?:unknown|unconfirmed|not confirmed)\b', suffix, re.I)
        if uncertain:
            return BackupEvidence('ambiguous', 'conditional_or_conflicting_text')
        return BackupEvidence('failure', 'explicit_failure_text')
    if re.search(r'\b(?:if|may|might|could|would|whether|unknown|unconfirmed|not confirmed)\b', cleaned, re.I):
        return BackupEvidence('ambiguous', 'conditional_or_conflicting_text')
    if invalid_diagnostic:
        return BackupEvidence('ambiguous', 'invalid_diagnostic_field')
    completed = bool(re.search(r'\b(?:completed|finished|succeeded)\b', cleaned, re.I))
    if (status in ('success', 'succeeded', 'ok') and completed) or _SUCCESS.search(cleaned):
        return BackupEvidence('success', 'explicit_success')
    return BackupEvidence('ambiguous', 'no_explicit_outcome')
