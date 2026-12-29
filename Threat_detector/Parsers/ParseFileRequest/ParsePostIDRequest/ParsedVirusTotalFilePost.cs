using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.Parsers.ParseFileRequest.ParsePostIDRequest
{
    public class ParsedVirusTotalFilePost
    {
        private readonly ILogger<ParsedVirusTotalFilePost> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParsedVirusTotalFilePost(ILogger<ParsedVirusTotalFilePost> logger)
        {
            _logger = logger;
        }
        public async Task<ParsedVirusTotalFileUploadData> ParsingMethod(ReadOnlyMemory<byte> bytes, CancellationToken cancellation)
        {
            if (bytes.Length == 0 || bytes.IsEmpty)
            {
                _logger.LogWarning("❌ Получены пустые данные для парсинга VirusTotal");
                return new ParsedVirusTotalFileUploadData();
            }

            try
            {
                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                var doc = JsonDocument.Parse(bytes.ToArray());
                var root = doc.RootElement;

                if (root.TryGetProperty("DataId", out JsonElement elementId) && root.TryGetProperty("Status", out JsonElement elementStatus))
                {
                    var jsonser = JsonSerializer.Deserialize<VirusTotalFileAnalysisResponse>(bytes.ToArray());

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации VirusTotal");
                        return new ParsedVirusTotalFileUploadData();
                    }

                    ParsedVirusTotalFileUploadData parsedVirusTotalFileUploadData = ToFlatModel(jsonser);
                    return parsedVirusTotalFileUploadData;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON VirusTotal");
                    return new ParsedVirusTotalFileUploadData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON MetaDefender File: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileUploadData();
            }
            catch (TaskCanceledException ex) when (!cancellation.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileUploadData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileUploadData();
            }
        }
        public ParsedVirusTotalFileUploadData ToFlatModel(VirusTotalFileAnalysisResponse nested)
        {
            if (nested == null || nested.Data == null)
            {
                return new ParsedVirusTotalFileUploadData();
            }

            var flat = new ParsedVirusTotalFileUploadData
            {
                AnalysisId = nested.Data.Id,
                Type = nested.Data.Type,
                SelfLink = nested.Data.Links.Self
            };

            return flat;
        }
    }
}
