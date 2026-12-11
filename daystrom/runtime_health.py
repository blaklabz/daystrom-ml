"""Startup revision identity for bounded authenticated deployment checks."""
import os
from pathlib import Path
import re
import subprocess
from datetime import datetime, timezone


def capture_release(root=None):
    root = Path(root or Path(__file__).resolve().parents[1]).resolve()
    base = ['git','--no-optional-locks','-c','safe.directory='+str(root),'-C',str(root)]
    try:
        revision = subprocess.run(base+['rev-parse','HEAD'],capture_output=True,text=True,
                                  check=True,timeout=3).stdout.strip()
        dirty = bool(subprocess.run(base+['status','--porcelain','--untracked-files=no'],
                                   capture_output=True,text=True,check=True,timeout=3).stdout.strip())
        if not re.fullmatch('[a-f0-9]{40}',revision):
            raise ValueError('Invalid release identity')
        return {'revision':revision,'tracked_dirty':dirty}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'revision':None,'tracked_dirty':None}


RELEASE = capture_release()
STARTED_AT = datetime.now(timezone.utc).isoformat()


def snapshot():
    ready = RELEASE['revision'] is not None and RELEASE['tracked_dirty'] is False
    return {'status':'ok' if ready else 'not_ready', **RELEASE,
            'started_at':STARTED_AT,'pid':os.getpid(),
            'note':'Startup source identity only; database readiness is checked separately.'}
