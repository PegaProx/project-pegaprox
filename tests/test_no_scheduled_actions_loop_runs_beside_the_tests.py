"""The loop of the scheduled actions is started five seconds after pegaprox.api.reports is
imported (the block at the end of that module), in each test worker too. Left running it acted
on whatever HA state and spies the test of the moment had set up: a test that spied on what a
new leader reports as missed got the scheduled actions' report as well, whenever the loop woke
in the minute that test ran.

The start the import makes is the one this calls; afterwards no loop may run.
"""

from pegaprox.api import schedules


def test_the_start_that_importing_the_reports_makes_runs_no_loop_in_a_test_worker():
    import pegaprox.api.reports as reports
    reports.start_scheduler()
    thread = schedules._scheduler_thread
    assert not (thread and thread.is_alive()), 'a loop of the scheduled actions runs beside the tests'
    assert schedules._scheduler_running is False
