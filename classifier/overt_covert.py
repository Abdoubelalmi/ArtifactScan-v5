"""
classifier/overt_covert.py
Classifies flagged artifacts as OVERT or COVERT anti-forensic activity.

OVERT  — visible, detectable without deep analysis (log clearing event left behind,
         SDelete rename pattern in MFT, zero-size EVTX file, Event ID 1102).
         Attacker was sloppy or didn't care about stealth.

COVERT — hidden, requires cross-source inconsistency to detect (timestomping with
         no direct evidence, prefetch silently deleted, ADS hidden payload,
         UAC bypass via registry, process masquerade).
         Attacker was sophisticated and tried to be invisible.

Classification is based on rule tags — each tag maps to one class.
Artifacts with both overt and covert tags = COVERT (more dangerous).
Unclassified flagged artifacts = UNKNOWN.
"""

import pandas as pd

# Tags that are OVERT — attacker left a visible trace of the anti-forensic act itself
OVERT_TAGS = {
    "L1:win_log_cleared_direct",     # Event ID 1102/104 is visible
    "L1:win_log_zero_evtx",          # Zero-size log file is obvious
    "L2:linux_log_cleared",          # Empty log file visible
    "L2:shell_history_wiped",        # Empty history file visible
    "L4:auditd_stopped",             # Service stop recorded
    "L4:auditd_log_cleared",         # Empty audit log visible
    "S1:sdelete_rename_pattern",     # ZZZZZ pattern visible in MFT
    "S1:executable_in_recycle_bin",  # Executable in recycle bin obvious
    "S3:vss_deletion_cmdline",       # VSS deletion command in logs
    "S3:vss_deletion_event",         # VSS event recorded
    "S3:vssadmin_execution",         # vssadmin execution recorded
    "X1:security_tool_disabled",     # Stop command recorded
    "X2:event_logging_disabled",     # Disable command recorded
    "O2:compiler_executed",          # Compiler execution visible
    "B1:bits_job_created",           # BITS job creation logged
    "F1:chmod_sensitive_path",       # chmod command visible
    "D1:live_log_deleted",           # Live deletion caught
    "D1:live_log_truncated",         # Live truncation caught
    "D4:live_antif_command",         # AF command caught live
    "D4:live_vssadmin_execution",    # vssadmin caught live
    "D4:live_auditd_manipulation",   # auditd manipulation live
    "D4:live_secure_delete_tool",    # secure delete tool caught
}

# Tags that are COVERT — requires forensic analysis to detect, no obvious trace
COVERT_TAGS = {
    "T1:timestomp_SI_FN",            # Requires SI/FN comparison
    "T2:created_after_modified",     # Requires timestamp analysis
    "T2:created_after_accessed",     # Requires timestamp analysis
    "T3:timestamp_cluster_outlier",  # Requires statistical analysis
    "T3:impossible_year",            # Requires knowing valid date ranges
    "L2:history_env_disabled",       # Hidden in shell config
    "L3:prefetch_deleted_mft",       # MFT forensics required
    "L3:prefetch_missing_shimcache", # Cross-source required
    "L4:auditd_rules_disabled",      # Hidden in config
    "L5:usn_journal_gap",            # Requires USN analysis
    "E1:deleted_after_execution",    # Cross-source required
    "E2:process_masquerade",         # Requires path whitelist
    "E3:suspicious_parent_child",    # Requires process tree
    "E4:lolbas_execution",           # Requires LOLBAS knowledge
    "P1:orphaned_run_key",           # Registry vs MFT comparison
    "P2:task_no_binary",             # Task vs MFT comparison
    "P3:service_no_binary",          # Service vs MFT comparison
    "P4:cron_no_binary",             # Cron vs filesystem comparison
    "S1:wiped_executable",           # Zero-size deleted exe
    "S2:alternate_data_stream",      # Requires ADS awareness
    "S2:ads_executable_payload",     # Requires ADS analysis
    "S4:hidden_executable_win",      # Requires attribute analysis
    "S4:hidden_executable_linux",    # Dotfile in temp
    "S4:executable_in_devshm",       # Requires path awareness
    "X1:sysmon_service_removed",     # Requires registry analysis
    "X1:defender_disabled_registry", # Requires registry analysis
    "X2:etw_provider_disabled",      # Requires ETW knowledge
    "O1:high_entropy_executable",    # Requires entropy analysis
    "O1:suspicious_executable_location", # Requires context
    "O3:powershell_base64_encoded",  # Requires PS analysis
    "O3:invoke_expression_obfuscation", # Requires PS analysis
    "O3:string_concatenation_obfuscation", # Requires analysis
    "O3:env_variable_execution",     # Requires analysis
    "A1:suspicious_setuid_binary",   # Requires permission analysis
    "A2:uac_bypass_registry",        # Requires registry analysis
    "R1:ifeo_debugger_hijack",       # Requires IFEO knowledge
    "R1:appinit_dlls_modified",      # Requires registry analysis
    "R1:winlogon_hijack",            # Requires registry analysis
    "R1:lsa_provider_modified",      # Requires LSA knowledge
    "V1:direct_volume_access",       # Requires raw access detection
    "V1:raw_disk_tool_executed",     # Requires tool awareness
    "C1:root_cert_store_modified",   # Requires cert store analysis
    "C1:root_cert_installed_certutil", # Requires certutil analysis
    "D2:live_timestamp_modification",  # Requires live monitoring
    "D3:live_sdelete_rename",          # Requires live monitoring
    "D5:live_exec_from_temp",          # Requires live monitoring
    "D3:live_process_injection_attempt", # Requires live monitoring
    "D5:live_suspicious_spawn",        # Requires live monitoring
    "B1:bits_external_download",       # Requires network context
}


def classify(df: pd.DataFrame) -> pd.DataFrame:
    """
    Add 'classification' column to each flagged artifact.
    Values: 'OVERT', 'COVERT', 'UNKNOWN', '' (not flagged).
    """
    def _classify_row(row):
        flags = row.get("rule_flags", [])
        if not flags:
            return ""
        score = row.get("anomaly_score", 0)
        if score == 0:
            return ""
        has_overt  = any(t in OVERT_TAGS  for t in flags)
        has_covert = any(t in COVERT_TAGS for t in flags)
        if has_covert:
            return "COVERT"   # covert takes priority
        if has_overt:
            return "OVERT"
        return "UNKNOWN"

    df["classification"] = df.apply(_classify_row, axis=1)
    return df

# Alias for unified interface
classify_artifacts = classify
