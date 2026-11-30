/**
 * CanaryGuard — TypeScript Domain & Flask API Contracts
 * Accurately mirrors the Python Flask `/api/status` response in `core/controller.py`
 * and `dashboard/routes.py`. Never fabricates PIDs, incidents, or backup results.
 */

export type NavSectionId =
  | "OVERVIEW"
  | "CANARY_PROTECTION"
  | "THREAT_ACTIVITY"
  | "PROCESS_CONTROL"
  | "BACKUP_RECOVERY";

export interface ConsoleEntry {
  id: string;
  timestamp: string;
  tone: "info" | "success" | "warning" | "error" | "command";
  text: string;
}

/* Python Flask `/api/status` Response Shapes */
export interface BackendCanaryFile {
  id: number;
  file_path: string;
  rel_path: string;
  description: string;
  sha256_hash: string;
  created_at: string;
  status: "INTACT" | "TAMPERED" | "DELETED";
}

export interface BackendIncident {
  id: number;
  timestamp: string;
  event_type: string;
  file_path: string;
  severity: string;
  detection_reason: string;
  process_pid: number | null;
  process_name: string | null;
  attribution_type: string;
  entropy: number | null;
  containment_status: string;
  recovery_status: string;
}

export interface BackendRecentEvent {
  timestamp: string;
  event_type: string;
  file_path: string;
  is_canary: boolean;
  entropy: number | null;
  entropy_category: string;
  severity: string;
  reason: string;
}

export interface BackendEntropyReading {
  timestamp: string;
  file_path: string;
  entropy: number;
  category: string;
  is_high: boolean;
}

export interface BackendRecoveryResult {
  status: string;
  error?: string;
  total_backed_up: number;
  restored_count: number;
  verified_count: number;
  failed_count: number;
  stray_files_removed?: number;
  verification_rate: number;
  failed_files?: string[];
  restored_at: string;
}

export interface BackendDashboardState {
  monitoring_active: boolean;
  observer_backend?: string;
  system_banner: string;
  activity_state: string;
  protected_folder: {
    path: string;
    exists: boolean;
    total_monitored_files: number;
    sample_files: number;
    canary_files_present: number;
  };
  canaries: {
    total_canaries: number;
    intact_canaries: number;
    compromised_canaries: number;
    explanation: string;
    files: BackendCanaryFile[];
  };
  incidents_total: number;
  incidents: BackendIncident[];
  process: {
    has_tracked_process: boolean;
    is_alive: boolean;
    pid: number | null;
    process_name: string | null;
    script: string | null;
    attribution: string;
    status_label: string;
    os_status: string;
    memory_rss_mb: number;
    memory_vms_mb?: number;
    cpu_percent?: number;
    nice_priority?: number | null;
    cmdline: string;
    proc_details: {
      proc_available?: boolean;
      kernel_state?: string | null;
      vm_rss_kb?: string | null;
      vm_size_kb?: string | null;
      threads?: string | null;
      ppid?: string | null;
      write_bytes?: number | null;
    };
    containment_latency_ms: number | null;
  };
  resources?: {
    system_memory: {
      total_mb: number;
      used_mb: number;
      available_mb: number;
      percent_used: number;
      swap_percent?: number;
    };
    system_cpu: {
      cpu_percent: number;
      cpu_count: number;
      load_avg_1m: number | null;
    };
    daemon_process: {
      pid: number;
      rss_mb: number;
      vms_mb: number;
      threads: number;
    };
    storage: {
      disk_free_gb: number;
      filesystem_type: string;
    };
    sync_safety: string;
  };
  recent_events: BackendRecentEvent[];
  recent_entropy: BackendEntropyReading[];
  metrics: {
    detection_latency_ms: number | null;
    containment_latency_ms: number | null;
    files_modified_before_containment: number | null;
    queue_depth: number;
  };
  backup: {
    has_backup: boolean;
    backup_created_at: string | null;
    total_backed_up: number;
    last_recovery: BackendRecoveryResult | null;
  };
  thresholds: {
    burst_window_seconds: number;
    burst_file_threshold: number;
    high_entropy_threshold: number;
  };
}
