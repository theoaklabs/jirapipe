-- JiraPipe Analytics Starter Pack: Sprint Velocity, Completion Rate & Logged Hours
-- Note: issues.sprint_id represents each issue's active or latest assigned sprint.

WITH worklog_totals AS (
    SELECT
        issue_id,
        SUM(time_spent_seconds) / 3600.0 AS logged_hours
    FROM worklogs
    GROUP BY issue_id
)
SELECT
    s.sprint_id,
    s.name AS sprint_name,
    s.state AS sprint_state,
    s.start_date,
    s.end_date,
    s.complete_date,
    COUNT(i.issue_id) AS total_issues,
    SUM(CASE WHEN i.issue_id IS NOT NULL AND LOWER(COALESCE(i.status_category, '')) = 'done' THEN 1 ELSE 0 END) AS completed_issues,
    SUM(CASE WHEN i.issue_id IS NOT NULL AND LOWER(COALESCE(i.status_category, '')) <> 'done' THEN 1 ELSE 0 END) AS carryover_issues,
    ROUND(
        100.0 * SUM(CASE WHEN i.issue_id IS NOT NULL AND LOWER(COALESCE(i.status_category, '')) = 'done' THEN 1 ELSE 0 END)
        / NULLIF(COUNT(i.issue_id), 0),
        2
    ) AS completion_rate_pct,
    ROUND(COALESCE(SUM(w.logged_hours), 0), 2) AS total_logged_hours
FROM sprints AS s
LEFT JOIN issues AS i
    ON i.sprint_id = s.sprint_id
LEFT JOIN worklog_totals AS w
    ON w.issue_id = i.issue_id
GROUP BY
    s.sprint_id,
    s.name,
    s.state,
    s.start_date,
    s.end_date,
    s.complete_date
-- BigQuery: ORDER BY s.start_date IS NULL ASC, s.start_date DESC
ORDER BY s.start_date DESC NULLS LAST;
