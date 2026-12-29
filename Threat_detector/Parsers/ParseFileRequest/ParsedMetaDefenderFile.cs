using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.Parsers.ParseFileRequest
{
    public class ParsedMetaDefenderFile
    {
        private readonly ILogger<ParsedMetaDefenderFile> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParsedMetaDefenderFile(ILogger<ParsedMetaDefenderFile> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedMetaDefenderFileData> ParsedMethod(ReadOnlyMemory<byte> values, CancellationToken cancellationToken)
        {
            try
            {
                if (values.IsEmpty || values.Length == 0)
                {
                    _logger.LogWarning("❌ Получены пустые данные для парсинга MetaDefender File");
                    return new ParsedMetaDefenderFileData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDoc = JsonDocument.Parse(values.ToArray());

                var root = jsonDoc.RootElement;

                if (root.TryGetProperty("file_id", out JsonElement fileIdElement))
                {
                    var jsonSer = JsonSerializer.Deserialize<MetaDefenderFileResponse>(values.ToArray(), options);

                    if (jsonSer == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации MetaDefender File");
                        return new ParsedMetaDefenderFileData();
                    }

                    ParsedMetaDefenderFileData flatModel = ToFlatModel(jsonSer);
                    return flatModel;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON MetaDefender File");
                    return new ParsedMetaDefenderFileData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON MetaDefender File: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
        }

        public ParsedMetaDefenderFileData ToFlatModel(MetaDefenderFileResponse nested)
        {
            if (nested == null)
            {
                return new ParsedMetaDefenderFileData();
            }

            var process = nested.ProcessInfo;
            var scan = nested.ScanResults;
            var fileInfo = nested.FileInfo;
            var filetype = nested.FiletypeInfo;
            var aigcd = nested.AigcdInfo;
            var sbom = nested.SbomInfo;

            var flat = new ParsedMetaDefenderFileData
            {
                DataId = nested.DataId,
                FileId = nested.FileId,
                Sha256 = nested.Sha256,
                Sha1 = nested.Sha1,
                Status = nested.Status,
                InQueue = nested.InQueue,
                QueuePriority = nested.QueuePriority,
                Sandbox = nested.Sandbox,
                Stored = nested.Stored,
                ProcessProgressPercentage = process.ProgressPercentage,
                ProcessResult = process.Result,
                ProcessBlockedReason = process.BlockedReason,
                ProcessProfile = process.Profile,
                ScanResultsStartTime = scan.StartTime,
                ScanResultsTotalTime = scan.TotalTime,
                ScanResultsTotalAvs = scan.TotalAvs,
                ScanResultsTotalDetectedAvs = scan.TotalDetectedAvs,
                ScanResultsProgressPercentage = scan.ProgressPercentage,
                ScanAllResultA = scan.ScanAllResultA,
                CurrentAvResultA = scan.CurrentAvResultA,
                FileSize = fileInfo.FileSize,
                UploadTimestamp = fileInfo.UploadTimestamp,
                FileInfoMd5 = fileInfo.Md5,
                FileInfoFileType = fileInfo.FileType,
                FileInfoFileTypeCategory = fileInfo.FileTypeCategory,
                FileInfoFileTypeDescription = fileInfo.FileTypeDescription,
                FileInfoFileTypeExtension = fileInfo.FileTypeExtension,
                FileInfoEncryptionStrength = fileInfo.EncryptionStrength,
                FileInfoDisplayName = fileInfo.DisplayName,
                FiletypeInfoFinalVerdict = filetype.FinalVerdict.Verdict,
                FiletypeInfoVersion = filetype.Version,
                AigcdInfoFinalVerdict = aigcd.FinalVerdict.Verdict,
                AigcdInfoResultTemplateHash = aigcd.ResultTemplateHash,
                AigcdInfoRetried = aigcd.Retried,
                SbomInfoErrCode = sbom.ErrCode,
                SbomInfoErrDetails = sbom.ErrDetails,
                RestVersion = nested.RestVersion,
                ProcessingRegion = nested.ProcessingRegion,
                ShareFile = nested.ShareFile,
                PrivateProcessing = nested.PrivateProcessing
            };

            return flat;
        }
    }
}
