"""Read-only public feature notice written by the root deployment helper."""
import json
from pathlib import Path
import re
import stat

NOTICE=Path('/var/lib/daystrom-updates/announcement.json')


def read_notice(revision, *, path=NOTICE, owner_uid=0):
    try:
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=owner_uid or info.st_mode & 0o022 or info.st_size>8192:
            return None
        with path.open() as stream:raw=stream.read(8193)
        if len(raw)>8192:return None
        value=json.loads(raw)
        if (not isinstance(value,dict) or not re.fullmatch('[a-f0-9]{40}',revision or '')
                or value.get('service')!='Daystrom' or value.get('id')!=revision
                or value.get('commit')!=revision or value.get('revision_verified') is not True
                or type(value.get('burst_count')) is not int or not 1<=value['burst_count']<=20):return None
        notes=value.get('updates')
        if (not isinstance(notes,list) or not 1<=len(notes)<=4 or
            any(not isinstance(note,str) or not 1<=len(note.strip())<=160 or
                re.search(r'[\x00-\x1f]|<@|@everyone|@here',note) for note in notes)):return None
        return {key:value.get(key) for key in ('service','id','commit','previous_commit','updates',
                                               'burst_count','deployed_at','revision_verified')}
    except (OSError,ValueError,TypeError):return None
