-- JiraPipe Analytics Starter Pack: Jira Service Management (JSM) SLA Compliance
-- Averages elapsed and goal minutes over completed cycles so open tickets do not skew metrics.
-- Note: breached_cycles counts all cycles (ongoing + completed); compliance_pct measures completed cycles.

SELECT
    c.sla_name,
    i.project_key,
    COUNT(*) AS total_cycles,
    SUM(CASE WHEN c.is_completed THEN 1 ELSE 0 END) AS completed_cycles,
    SUM(CASE WHEN c.breached THEN 1 ELSE 0 END) AS breached_cycles,
    ROUND(
        100.0 * SUM(CASE WHEN c.is_completed AND c.breached = FALSE THEN 1 ELSE 0 END)
        / NULLIF(SUM(CASE WHEN c.is_completed AND c.breached IS NOT NULL THEN 1 ELSE 0 END), 0),
        2
    ) AS compliance_pct,
    ROUND(AVG(CASE WHEN c.is_completed THEN c.elapsed_millis END) / 60000.0, 2) AS avg_elapsed_minutes,
    ROUND(AVG(CASE WHEN c.is_completed THEN c.goal_millis END) / 60000.0, 2) AS avg_goal_minutes
FROM jsm_sla_cycles AS c
LEFT JOIN issues AS i
    ON i.issue_id = c.issue_id
GROUP BY c.sla_name, i.project_key
-- BigQuery: ORDER BY i.project_key IS NULL ASC, i.project_key ASC, c.sla_name IS NULL ASC, c.sla_name ASC
ORDER BY i.project_key ASC NULLS LAST, c.sla_name ASC NULLS LAST;
