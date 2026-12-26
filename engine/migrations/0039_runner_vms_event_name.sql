-- SPDX-License-Identifier: MIT
-- Persist the GitHub Actions event name (e.g. pull_request, push) on runner_vms
-- so PR cache isolation applies even when a pull_request job uses a branch ref.
ALTER TABLE runner_vms
    ADD COLUMN IF NOT EXISTS event_name TEXT NOT NULL DEFAULT '';
