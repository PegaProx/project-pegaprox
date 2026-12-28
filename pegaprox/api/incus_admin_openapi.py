# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the administration of Incus profiles and projects
beyond the route table - MK Dec 2026 (#542, phase 4b)

The generator (cli/gen_openapi.py) derives paths, permissions, summary and description from
the app and gives every operation a 200. A create of a profile or a project answers 201:
those answers live here, and the generator puts them on the operations it derives. See
pegaprox/api/ocfs2_openapi.py for what a part may hold, and run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

after a change here.
"""

PROFILES = '/api/clusters/{cluster_id}/incus/profiles'
PROJECTS = '/api/clusters/{cluster_id}/incus/projects'


def parts():
    """{(openapi path, method): part} of every route described here."""
    return {
        (PROFILES, 'post'): {'responses': {
            '201': 'Made: {success, name, project (where it was made), asked, action created, etag, used_by, '
                   'applied_to_all, warnings, message}',
            '409': 'INCUS_PROFILE_CONFIRM (with confirm {used_by, lands_in}) or INCUS_PROFILE_BUSY: nothing was '
                   'made. INCUS_PROFILE_EXISTS: the project has a profile of that name that is not as this create '
                   'asked for it; after an answer of Incus that was lost it may be the one this create made and '
                   'someone changed since, so read it before it is used',
            '504': 'INCUS_PROFILE_UNKNOWN: Incus did not answer and the profile could not be read back',
        }},
        (PROJECTS, 'post'): {'responses': {
            '201': 'Made: the project as the editor reads it, with action created, its etag and grants 0',
            '409': 'INCUS_PROJECT_EXISTS, INCUS_PROJECT_GRANTED (a grant names a project of that name already) '
                   'or INCUS_PROJECT_BUSY; nothing was made',
            '504': 'INCUS_PROJECT_UNKNOWN: Incus did not answer and the project could not be read back',
        }},
    }
