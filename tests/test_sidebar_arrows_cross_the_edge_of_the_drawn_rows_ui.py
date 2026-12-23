"""Up and Down in a long guest list of the sidebar tree walk the whole list, not the rows drawn.

A list of more than 200 guests draws the rows near the view (SideRowWindow, cr.js). Down on the last
row drawn goes to the next guest of the list, drawn first; Up on the first row drawn goes to the guest
before it, not to a node row above the list; Down on the last node row goes to the first guest of
the list, wherever the drawn part starts. The focus is set without a scroll here, so the window has
not moved on before the key.

In Chromium against the fake of tests/test_ha_ui.py, as the windowing tests; skips without
Playwright. MK Dec 2026
"""
from test_sidebar_tree_draws_rows_in_view_ui import BIG, BOX, GROUP, _active, _vmid_of, browser, open_app  # noqa: F401

DRAWN = """() => Array.from(document.querySelectorAll('.cr-sidebar .corp-inline-tree > [data-tree-pos]'))
    .map(e => Number(e.getAttribute('data-tree-pos')))"""


def _focus(page, selector):
    """Focus without scrolling it into view: the drawn part stays where it is."""
    page.evaluate('(s) => document.querySelector(s).focus({ preventScroll: true })', selector)


def _pos(page):
    return page.evaluate('() => document.activeElement && document.activeElement.getAttribute("data-tree-pos")')


def test_runtime_down_on_the_last_row_drawn_goes_to_the_next_guest(open_app):
    app = open_app(BIG)
    page = app.page
    drawn = page.evaluate(DRAWN)
    last = drawn[-1]
    assert last < BIG - 1
    _focus(page, f'.cr-sidebar .corp-inline-tree > [data-tree-pos="{last}"]')
    page.keyboard.press('ArrowDown')
    assert _pos(page) == str(last + 1)
    assert _active(page)['vmid'] == str(_vmid_of(last + 1))
    assert not app.errors, app.errors


def test_runtime_up_on_the_first_row_drawn_and_down_from_the_nodes_stay_in_the_list(open_app):
    app = open_app(BIG)
    page = app.page
    g = page.evaluate(GROUP)
    # scroll to the middle of the list: the drawn part starts far below the first guest
    page.evaluate('''([box, at]) => {
        const b = (new Function('return (' + box + ')()'))();
        const grp = document.querySelector('.cr-sidebar .corp-inline-tree');
        b.scrollTop += grp.getBoundingClientRect().top + at - b.getBoundingClientRect().top - 200;
    }''', [BOX, (g['lead'] + 5000) * g['row']])
    page.wait_for_function(f'() => ({DRAWN})()[0] > 1000', timeout=5000)
    first = page.evaluate(DRAWN)[0]
    _focus(page, f'.cr-sidebar .corp-inline-tree > [data-tree-pos="{first}"]')
    page.keyboard.press('ArrowUp')
    assert _pos(page) == str(first - 1)
    assert _active(page)['vmid'] == str(_vmid_of(first - 1))
    # the last node row, while the drawn part is still down there: Down is the first guest of the list
    page.evaluate('''([box, at]) => {
        const b = (new Function('return (' + box + ')()'))();
        const grp = document.querySelector('.cr-sidebar .corp-inline-tree');
        b.scrollTop += grp.getBoundingClientRect().top + at - b.getBoundingClientRect().top - 200;
    }''', [BOX, (g['lead'] + 5000) * g['row']])
    page.wait_for_function(f'() => ({DRAWN})()[0] > 1000', timeout=5000)
    page.evaluate('''() => {
        const rows = document.querySelectorAll('.cr-sidebar .corp-inline-tree > [role=treeitem]:not([data-tree-pos])');
        rows[rows.length - 1].focus({ preventScroll: true });
    }''')
    page.keyboard.press('ArrowDown')
    assert _pos(page) == '0'
    assert _active(page)['vmid'] == str(_vmid_of(0))
    assert not app.errors, app.errors
