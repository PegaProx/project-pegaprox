"""The pixel guard of tests/test_corp_redesigned_guard_ui.py for corporate-light, in a file of its own:
pytest-xdist's loadfile keeps a file on one worker, and together they set the length of the suite.
Classic Corporate is gone with 1.6, so it checks that a light account on it opens the redesign.
"""
import pytest

from test_corp_redesigned_guard_ui import RETIRED_VIEWS, browser, bundles, same_as_the_redesign  # noqa: F401 (fixtures)


@pytest.mark.parametrize('view', RETIRED_VIEWS)
def test_classic_corporate_light_opens_the_redesign(browser, bundles, view):  # noqa: F811
    same_as_the_redesign(browser, bundles, 'light', view)
