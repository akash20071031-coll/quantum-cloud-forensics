# Synthetic Cross-Provider Cloud Forensic Dataset [SYNTHETIC]

**Notice:** Every file, hash, account identifier, device ID, SQLite table, and log entry in this directory is **SYNTHETIC** and generated solely for offline forensic research, pipeline validation, and academic demonstration.

## Directory Structure
- `clean_baseline/`: Coherent multi-provider sync sequence across Google Drive, Dropbox, OneDrive, and iCloud Drive with matching SHA-256 content hashes and aligned timestamps.
- `tampered_scenario/`: Investigation dataset containing realistic forensic anomalies across all four providers plus an unsupported binary cache file:
  1. **Cross-provider hash mismatch**: `Q4_Financial_Audit.xlsx` has conflicting SHA-256 hashes between Google Drive and Dropbox.
  2. **Timestamp conflict**: `Merger_Memo.docx` shares an identical SHA-256 hash across OneDrive and iCloud Drive, but timestamps diverge by 480 seconds (>120s threshold).
  3. **Possible deletion trace + contradictory sync**: `Secret_Project_Keys.txt` shows an upload on Google Drive and a deletion trace (`trashed`) in Dropbox within 60 seconds.
  4. **Duplicate contradictory records**: `Board_Minutes_2026.pdf` has duplicate timestamped entries in Dropbox CSV with conflicting file sizes.
  5. **Unexpected metadata change**: `Payroll_Summary.csv` shows a `metadata_change` / size shift without a modification record in OneDrive logs.
  6. **Sync inconsistency**: `R_and_D_Budget.xlsx` reports a `sync_conflict` state in OneDrive ODL-style logs.
  7. **Cross-provider evidence gap**: `Acquisition_Draft.docx` is modified on Google Drive with no counterpart in other active providers for the same account.
  8. **Unsupported binary fallback**: `cloud_blob_cache.bin` (binary payload) is preserved intact without fabricating events.
- `ground_truth.json`: Machine-readable ground truth labels for the Research Evaluation Module.
