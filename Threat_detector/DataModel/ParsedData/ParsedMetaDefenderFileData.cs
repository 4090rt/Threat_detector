using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных MetaDefender для файла для работы внутри приложения.
    /// Только поля из JSON-ответа, без выдуманных свойств.
    /// Составлено по реальному JSON-ответу MetaDefender (GET /v4/file/{hash}).
    /// </summary>
    public class ParsedMetaDefenderFileData
    {
        // Идентификаторы
        [JsonPropertyName("data_id")]
        public string DataId { get; set; } = string.Empty;

        [JsonPropertyName("file_id")]
        public string FileId { get; set; } = string.Empty;

        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        // Статус анализа
        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;

        [JsonPropertyName("in_queue")]
        public int InQueue { get; set; }

        [JsonPropertyName("queue_priority")]
        public string QueuePriority { get; set; } = string.Empty;

        [JsonPropertyName("sandbox")]
        public bool Sandbox { get; set; }

        [JsonPropertyName("stored")]
        public bool Stored { get; set; }

        // Процесс анализа
        [JsonPropertyName("process_progress_percentage")]
        public int ProcessProgressPercentage { get; set; }

        [JsonPropertyName("process_result")]
        public string ProcessResult { get; set; } = string.Empty;

        [JsonPropertyName("process_blocked_reason")]
        public string ProcessBlockedReason { get; set; } = string.Empty;

        [JsonPropertyName("process_profile")]
        public string ProcessProfile { get; set; } = string.Empty;

        // Scan Results
        [JsonPropertyName("scan_results_start_time")]
        public string ScanResultsStartTime { get; set; } = string.Empty;

        [JsonPropertyName("scan_results_total_time")]
        public int ScanResultsTotalTime { get; set; }

        [JsonPropertyName("scan_results_total_avs")]
        public int ScanResultsTotalAvs { get; set; }

        [JsonPropertyName("scan_results_total_detected_avs")]
        public int ScanResultsTotalDetectedAvs { get; set; }

        [JsonPropertyName("scan_results_progress_percentage")]
        public int ScanResultsProgressPercentage { get; set; }

        [JsonPropertyName("scan_results_scan_all_result_a")]
        public string ScanAllResultA { get; set; } = string.Empty;

        [JsonPropertyName("scan_results_current_av_result_a")]
        public string CurrentAvResultA { get; set; } = string.Empty;

        // File Info
        [JsonPropertyName("file_info_file_size")]
        public long FileSize { get; set; }

        [JsonPropertyName("file_info_upload_timestamp")]
        public string UploadTimestamp { get; set; } = string.Empty;

        [JsonPropertyName("file_info_md5")]
        public string FileInfoMd5 { get; set; } = string.Empty;

        [JsonPropertyName("file_info_file_type")]
        public string FileInfoFileType { get; set; } = string.Empty;

        [JsonPropertyName("file_info_file_type_category")]
        public string FileInfoFileTypeCategory { get; set; } = string.Empty;

        [JsonPropertyName("file_info_file_type_description")]
        public string FileInfoFileTypeDescription { get; set; } = string.Empty;

        [JsonPropertyName("file_info_file_type_extension")]
        public string FileInfoFileTypeExtension { get; set; } = string.Empty;

        [JsonPropertyName("file_info_encryption_strength")]
        public string FileInfoEncryptionStrength { get; set; } = string.Empty;

        [JsonPropertyName("file_info_display_name")]
        public string FileInfoDisplayName { get; set; } = string.Empty;

        // Filetype Info
        [JsonPropertyName("filetype_info_final_verdict_verdict")]
        public string FiletypeInfoFinalVerdict { get; set; } = string.Empty;

        [JsonPropertyName("filetype_info_version")]
        public int FiletypeInfoVersion { get; set; }

        // AIGCD Info
        [JsonPropertyName("aigcd_info_final_verdict_verdict")]
        public string AigcdInfoFinalVerdict { get; set; } = string.Empty;

        [JsonPropertyName("aigcd_info_result_template_hash")]
        public string AigcdInfoResultTemplateHash { get; set; } = string.Empty;

        [JsonPropertyName("aigcd_info_retried")]
        public int AigcdInfoRetried { get; set; }

        // SBOM Info
        [JsonPropertyName("sbom_info_err_code")]
        public int SbomInfoErrCode { get; set; }

        [JsonPropertyName("sbom_info_err_details")]
        public string SbomInfoErrDetails { get; set; } = string.Empty;

        // Общие
        [JsonPropertyName("rest_version")]
        public string RestVersion { get; set; } = string.Empty;

        [JsonPropertyName("processing_region")]
        public string ProcessingRegion { get; set; } = string.Empty;

        [JsonPropertyName("share_file")]
        public int ShareFile { get; set; }

        [JsonPropertyName("private_processing")]
        public int PrivateProcessing { get; set; }

        // Вспомогательные вычисляемые свойства
        public bool IsThreatDetected => ScanResultsTotalDetectedAvs > 0;
    }
}
