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
    public class ParsedVirusTotalFile
    {
        private readonly ILogger<ParsedVirusTotalFile> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParsedVirusTotalFile(ILogger<ParsedVirusTotalFile> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedVirusTotalFileData> ParsedMethod(ReadOnlyMemory<byte> values, CancellationToken cancellationToken)
        {
            try
            {
                if (values.IsEmpty || values.Length == 0)
                {
                    _logger.LogWarning("❌ Получены пустые данные для парсинга VirusTotal File");
                    return new ParsedVirusTotalFileData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDoc = JsonDocument.Parse(values.ToArray());

                var root = jsonDoc.RootElement;

                if (root.TryGetProperty("data", out JsonElement dataElement) && dataElement.TryGetProperty("attributes", out JsonElement attributesElement))
                {
                    var jsonSer = JsonSerializer.Deserialize<VirusTotalFileResponse>(values.ToArray(), options);

                    if (jsonSer == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации VirusTotal File");
                        return new ParsedVirusTotalFileData();
                    }

                    ParsedVirusTotalFileData flatModel = ToFlatModel(jsonSer);
                    return flatModel;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON VirusTotal File");
                    return new ParsedVirusTotalFileData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON VirusTotal File: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
        }

        public ParsedVirusTotalFileData ToFlatModel(VirusTotalFileResponse nested)
        {
            if (nested == null || nested.Data == null)
            {
                return new ParsedVirusTotalFileData();
            }

            var data = nested.Data;
            var attrs = data.Attributes;

            var flat = new ParsedVirusTotalFileData
            {
                FileId = data.Id,
                FileTypeName = data.Type,
                Md5 = attrs.Md5,
                Sha1 = attrs.Sha1,
                Sha256 = attrs.Sha256,
                Ssdeep = attrs.Ssdeep,
                Tlsh = attrs.Tlsh,
                Reputation = attrs.Reputation,
                FileSize = attrs.FileSize,
                FileType = attrs.FileType,
                FileTypeDescription = attrs.FileTypeDescription,
                Magic = attrs.Magic,
                FirstSubmissionDate = attrs.FirstSubmissionDate,
                LastSubmissionDate = attrs.LastSubmissionDate,
                LastAnalysisDate = attrs.LastAnalysisDate,
                LastModificationDate = attrs.LastModificationDate,
                TimesSubmitted = attrs.TimesSubmitted,
                MaliciousCount = attrs.LastAnalysisStats.Malicious,
                SuspiciousCount = attrs.LastAnalysisStats.Suspicious,
                UndetectedCount = attrs.LastAnalysisStats.Undetected,
                HarmlessCount = attrs.LastAnalysisStats.Harmless,
                TimeoutCount = attrs.LastAnalysisStats.Timeout,
                TotalVotesHarmless = attrs.TotalVotes.Harmless,
                TotalVotesMalicious = attrs.TotalVotes.Malicious,
                Categories = attrs.Categories ?? new Dictionary<string, string>(),
                Tags = attrs.Tags ?? new List<string>(),
                ThreatNames = attrs.ThreatNames ?? new List<string>()
            };

            return flat;
        }
    }
}
