using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingFile
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа MetaDefender по файлу (GET /v4/file/{hash}).
    /// </summary>
    public class MetaDefenderFileResponse
    {
        [JsonPropertyName("data_id")]
        public string DataId { get; set; } = string.Empty;

        [JsonPropertyName("file_id")]
        public string FileId { get; set; } = string.Empty;

        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;

        [JsonPropertyName("in_queue")]
        public int InQueue { get; set; }

        [JsonPropertyName("queue_priority")]
        public string QueuePriority { get; set; } = string.Empty;

        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        [JsonPropertyName("last_sandbox_id")]
        public List<string> LastSandboxId { get; set; } = new();

        [JsonPropertyName("last_start_time")]
        public string LastStartTime { get; set; } = string.Empty;

        [JsonPropertyName("scan_result_history_length")]
        public int ScanResultHistoryLength { get; set; }

        [JsonPropertyName("votes")]
        public Votes Votes { get; set; } = new();

        [JsonPropertyName("sandbox")]
        public bool Sandbox { get; set; }

        [JsonPropertyName("process_info")]
        public ProcessInfo ProcessInfo { get; set; } = new();

        [JsonPropertyName("scan_results")]
        public ScanResults ScanResults { get; set; } = new();

        [JsonPropertyName("file_info")]
        public FileInfo FileInfo { get; set; } = new();

        [JsonPropertyName("filetype_info")]
        public FiletypeInfo FiletypeInfo { get; set; } = new();

        [JsonPropertyName("aigcd_info")]
        public AigcdInfo AigcdInfo { get; set; } = new();

        [JsonPropertyName("sbom_info")]
        public SbomInfo SbomInfo { get; set; } = new();

        [JsonPropertyName("rest_version")]
        public string RestVersion { get; set; } = string.Empty;

        [JsonPropertyName("processing_region")]
        public string ProcessingRegion { get; set; } = string.Empty;

        [JsonPropertyName("stored")]
        public bool Stored { get; set; }

        [JsonPropertyName("share_file")]
        public int ShareFile { get; set; }

        [JsonPropertyName("private_processing")]
        public int PrivateProcessing { get; set; }
    }

    public class Votes
    {
        [JsonPropertyName("down")]
        public int Down { get; set; }

        [JsonPropertyName("up")]
        public int Up { get; set; }
    }

    public class ProcessInfo
    {
        [JsonPropertyName("progress_percentage")]
        public int ProgressPercentage { get; set; }

        [JsonPropertyName("verdicts")]
        public List<string> Verdicts { get; set; } = new();

        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;

        [JsonPropertyName("blocked_reasons")]
        public List<string> BlockedReasons { get; set; } = new();

        [JsonPropertyName("post_processing")]
        public PostProcessing PostProcessing { get; set; } = new();

        [JsonPropertyName("profile")]
        public string Profile { get; set; } = string.Empty;

        [JsonPropertyName("blocked_reason")]
        public string BlockedReason { get; set; } = string.Empty;
    }

    public class PostProcessing
    {
        [JsonPropertyName("actions_failed")]
        public string ActionsFailed { get; set; } = string.Empty;

        [JsonPropertyName("actions_ran")]
        public string ActionsRan { get; set; } = string.Empty;

        [JsonPropertyName("copy_move_destination")]
        public string CopyMoveDestination { get; set; } = string.Empty;

        [JsonPropertyName("converted_destination")]
        public string ConvertedDestination { get; set; } = string.Empty;

        [JsonPropertyName("converted_to")]
        public string ConvertedTo { get; set; } = string.Empty;
    }

    public class ScanResults
    {
        [JsonPropertyName("scan_details")]
        public Dictionary<string, ScanDetail> ScanDetails { get; set; } = new();

        [JsonPropertyName("scan_all_result_i")]
        public int ScanAllResultI { get; set; }

        [JsonPropertyName("current_av_result_i")]
        public int CurrentAvResultI { get; set; }

        [JsonPropertyName("start_time")]
        public string StartTime { get; set; } = string.Empty;

        [JsonPropertyName("total_time")]
        public int TotalTime { get; set; }

        [JsonPropertyName("total_avs")]
        public int TotalAvs { get; set; }

        [JsonPropertyName("total_detected_avs")]
        public int TotalDetectedAvs { get; set; }

        [JsonPropertyName("progress_percentage")]
        public int ProgressPercentage { get; set; }

        [JsonPropertyName("scan_all_result_a")]
        public string ScanAllResultA { get; set; } = string.Empty;

        [JsonPropertyName("current_av_result_a")]
        public string CurrentAvResultA { get; set; } = string.Empty;
    }

    public class ScanDetail
    {
        [JsonPropertyName("scan_result_i")]
        public int ScanResultI { get; set; }

        [JsonPropertyName("scan_time")]
        public int ScanTime { get; set; }

        [JsonPropertyName("threat_found")]
        public string ThreatFound { get; set; } = string.Empty;

        [JsonPropertyName("def_time")]
        public string DefTime { get; set; } = string.Empty;
    }

    public class FileInfo
    {
        [JsonPropertyName("file_size")]
        public long FileSize { get; set; }

        [JsonPropertyName("upload_timestamp")]
        public string UploadTimestamp { get; set; } = string.Empty;

        [JsonPropertyName("md5")]
        public string Md5 { get; set; } = string.Empty;

        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("file_type_category")]
        public string FileTypeCategory { get; set; } = string.Empty;

        [JsonPropertyName("file_type_description")]
        public string FileTypeDescription { get; set; } = string.Empty;

        [JsonPropertyName("file_type_extension")]
        public string FileTypeExtension { get; set; } = string.Empty;

        [JsonPropertyName("encryption_strength")]
        public string EncryptionStrength { get; set; } = string.Empty;

        [JsonPropertyName("display_name")]
        public string DisplayName { get; set; } = string.Empty;
    }

    public class FiletypeInfo
    {
        [JsonPropertyName("file_info")]
        public FiletypeFileInfo FileInfo { get; set; } = new();

        [JsonPropertyName("final_verdict")]
        public FinalVerdict FinalVerdict { get; set; } = new();

        [JsonPropertyName("other_detections")]
        public List<OtherDetection> OtherDetections { get; set; } = new();

        [JsonPropertyName("result_template_hash")]
        public string ResultTemplateHash { get; set; } = string.Empty;

        [JsonPropertyName("spoofing_info")]
        public SpoofingInfo SpoofingInfo { get; set; } = new();

        [JsonPropertyName("version")]
        public int Version { get; set; }
    }

    public class FiletypeFileInfo
    {
        [JsonPropertyName("confidence_score")]
        public int ConfidenceScore { get; set; }

        [JsonPropertyName("description")]
        public string Description { get; set; } = string.Empty;

        [JsonPropertyName("detected_by")]
        public string DetectedBy { get; set; } = string.Empty;

        [JsonPropertyName("encrypted")]
        public bool Encrypted { get; set; }

        [JsonPropertyName("encryption_strength")]
        public string EncryptionStrength { get; set; } = string.Empty;

        [JsonPropertyName("extensions")]
        public string Extensions { get; set; } = string.Empty;

        [JsonPropertyName("groupID")]
        public string GroupId { get; set; } = string.Empty;

        [JsonPropertyName("groupIDs")]
        public List<string> GroupIds { get; set; } = new();

        [JsonPropertyName("group_description")]
        public string GroupDescription { get; set; } = string.Empty;

        [JsonPropertyName("likely_type_ids")]
        public List<LikelyTypeId> LikelyTypeIds { get; set; } = new();

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("typeID")]
        public string TypeId { get; set; } = string.Empty;

        [JsonPropertyName("type_hierarchy")]
        public List<string> TypeHierarchy { get; set; } = new();

        [JsonPropertyName("type_ids")]
        public List<string> TypeIds { get; set; } = new();
    }

    public class LikelyTypeId
    {
        [JsonPropertyName("detected_by")]
        public string DetectedBy { get; set; } = string.Empty;

        [JsonPropertyName("score")]
        public int Score { get; set; }

        [JsonPropertyName("typeID")]
        public string TypeId { get; set; } = string.Empty;
    }

    public class FinalVerdict
    {
        [JsonPropertyName("verdict")]
        public string Verdict { get; set; } = string.Empty;

        [JsonPropertyName("verdict_explanation")]
        public List<string> VerdictExplanation { get; set; } = new();
    }

    public class OtherDetection
    {
        [JsonPropertyName("description")]
        public string Description { get; set; } = string.Empty;

        [JsonPropertyName("detector")]
        public string Detector { get; set; } = string.Empty;

        [JsonPropertyName("score")]
        public double Score { get; set; }
    }

    public class SpoofingInfo
    {
        [JsonPropertyName("detection_result")]
        public string DetectionResult { get; set; } = string.Empty;

        [JsonPropertyName("result_explanation")]
        public string ResultExplanation { get; set; } = string.Empty;

        [JsonPropertyName("result_overview")]
        public string ResultOverview { get; set; } = string.Empty;
    }

    public class AigcdInfo
    {
        [JsonPropertyName("final_verdict")]
        public FinalVerdict FinalVerdict { get; set; } = new();

        [JsonPropertyName("result_description")]
        public ResultDescription ResultDescription { get; set; } = new();

        [JsonPropertyName("result_template_hash")]
        public string ResultTemplateHash { get; set; } = string.Empty;

        [JsonPropertyName("retried")]
        public int Retried { get; set; }
    }

    public class ResultDescription
    {
        [JsonPropertyName("feature_results")]
        public FeatureResults FeatureResults { get; set; } = new();
    }

    public class FeatureResults
    {
        [JsonPropertyName("detect_image")]
        public DetectImage DetectImage { get; set; } = new();
    }

    public class DetectImage
    {
        [JsonPropertyName("display_name")]
        public string DisplayName { get; set; } = string.Empty;

        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;

        [JsonPropertyName("ai_probability")]
        public double AiProbability { get; set; }

        [JsonPropertyName("detectors")]
        public Detectors Detectors { get; set; } = new();
    }

    public class Detectors
    {
        [JsonPropertyName("camera_metadata")]
        public CameraMetadata CameraMetadata { get; set; } = new();
    }

    public class CameraMetadata
    {
        [JsonPropertyName("display_name")]
        public string DisplayName { get; set; } = string.Empty;

        [JsonPropertyName("metrics")]
        public Metrics Metrics { get; set; } = new();
    }

    public class Metrics
    {
        [JsonPropertyName("has_camera_exif")]
        public CameraExif CameraExif { get; set; } = new();
    }

    public class CameraExif
    {
        [JsonPropertyName("display_name")]
        public string DisplayName { get; set; } = string.Empty;

        [JsonPropertyName("value")]
        public bool Value { get; set; }
    }

    public class SbomInfo
    {
        [JsonPropertyName("err_code")]
        public int ErrCode { get; set; }

        [JsonPropertyName("err_details")]
        public string ErrDetails { get; set; } = string.Empty;
    }
}
