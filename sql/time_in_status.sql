-- JiraPipe Analytics Starter Pack: Time in Status (Hours & Days)
-- Default syntax: PostgreSQL and DuckDB (on Parquet/S3).
-- BigQuery/Snowflake dialect adaptations noted inline below.
-- Uses JiraPipe's reconstructed initial creation rows (is_initial_state = TRUE)
-- so time spent in the initial status is never lost.

WITH status_events AS (
    SELECT
        issue_id,
        issue_key,
        to_string AS status_name,
        changed_at AS entered_at,
        LEAD(changed_at) OVER (
            PARTITION BY issue_id
            ORDER BY changed_at ASC, COALESCE(is_initial_state, FALSE) DESC, history_id ASC
        ) AS exited_at,
        is_initial_state
    FROM issue_field_history
    WHERE field_id = 'status'
      AND to_string IS NOT NULL
)
SELECT
    COALESCE(i.issue_key, e.issue_key) AS issue_key,
    i.project_key,
    i.issue_type,
    e.status_name,
    e.entered_at,
    -- BigQuery/Snowflake: use CURRENT_TIMESTAMP() with parentheses
    COALESCE(e.exited_at, CURRENT_TIMESTAMP) AS exited_or_now_at,
    e.is_initial_state,
    -- Postgres/DuckDB: EXTRACT(EPOCH FROM ...) / 3600.0
    -- BigQuery: CASE WHEN e.entered_at IS NULL THEN NULL WHEN COALESCE(e.exited_at, CURRENT_TIMESTAMP()) >= e.entered_at THEN ROUND(TIMESTAMP_DIFF(COALESCE(e.exited_at, CURRENT_TIMESTAMP()), e.entered_at, MILLISECOND) / 3600000.0, 2) ELSE 0.0 END
    -- Snowflake: CASE WHEN e.entered_at IS NULL THEN NULL WHEN COALESCE(e.exited_at, CURRENT_TIMESTAMP()) >= e.entered_at THEN ROUND(DATEDIFF('millisecond', e.entered_at, COALESCE(e.exited_at, CURRENT_TIMESTAMP())) / 3600000.0, 2) ELSE 0.0 END
    CASE
        WHEN e.entered_at IS NULL THEN NULL
        WHEN COALESCE(e.exited_at, CURRENT_TIMESTAMP) >= e.entered_at
        THEN ROUND(
            CAST(EXTRACT(EPOCH FROM (COALESCE(e.exited_at, CURRENT_TIMESTAMP) - e.entered_at)) / 3600.0 AS DECIMAL(18, 6)),
            2
        )
        ELSE 0.0
    END AS hours_in_status
FROM status_events AS e
LEFT JOIN issues AS i
    ON i.issue_id = e.issue_id
-- BigQuery: ORDER BY COALESCE(i.issue_key, e.issue_key) IS NULL ASC, COALESCE(i.issue_key, e.issue_key) ASC, e.entered_at IS NULL ASC, e.entered_at ASC
ORDER BY COALESCE(i.issue_key, e.issue_key) ASC NULLS LAST, e.entered_at ASC NULLS LAST;
