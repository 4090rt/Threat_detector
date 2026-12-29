using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.Parsers.ParseFileRequest.ParsePostIDRequest
{
    public class ParsedMetadefenderFilePost
    {
        private readonly ILogger<ParsedMetadefenderFilePost> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParsedMetadefenderFilePost(ILogger<ParsedMetadefenderFilePost> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedMetaDefenderFileUploadData> ParsingMethod(ReadOnlyMemory<byte> bytes, CancellationToken cancellation)
        {
            if (bytes.Length == 0 || bytes.IsEmpty)
            {
                _logger.LogWarning("❌ Получены пустые данные для парсинга MetaDefender File");
                return new ParsedMetaDefenderFileUploadData();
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
                    var jsonser = JsonSerializer.Deserialize<MetaDefenderFileUploadResponse>(bytes.ToArray());

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации MetaDefender File");
                        return new ParsedMetaDefenderFileUploadData();
                    }

                    ParsedMetaDefenderFileUploadData parsedVirusTotalFileUploadData = ToFlatModel(jsonser);
                    return parsedVirusTotalFileUploadData;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON MetaDefender File");
                    return new ParsedMetaDefenderFileUploadData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON MetaDefender File: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileUploadData();
            }
            catch (TaskCanceledException ex) when (!cancellation.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileUploadData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileUploadData();
            }
        }

        public ParsedMetaDefenderFileUploadData ToFlatModel(MetaDefenderFileUploadResponse nested)
        {
            if (nested == null)
            {
                return new ParsedMetaDefenderFileUploadData();
            }

            var flat = new ParsedMetaDefenderFileUploadData
            {
                DataId = nested.DataId,
                Status = nested.Status,
                InQueue = nested.InQueue,
                QueuePriority = nested.QueuePriority,
                Sha1 = nested.Sha1,
                Sha256 = nested.Sha256
            };

            return flat;
        }
    }
}
