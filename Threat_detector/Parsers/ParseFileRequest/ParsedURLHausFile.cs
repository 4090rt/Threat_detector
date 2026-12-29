using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.Parsers.ParseFileRequest
{
    public class ParsedURLHausFile
    {
        private readonly ILogger<ParsedURLHausFile> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParsedURLHausFile(ILogger<ParsedURLHausFile> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedUrlhausFileData> ParsedMethod(ReadOnlyMemory<byte> values, CancellationToken cancellationToken)
        {
            try
            {
                if (values.IsEmpty || values.Length == 0)
                {
                    _logger.LogWarning("❌ Получены пустые данные для парсинга URLhaus File");
                    return new ParsedUrlhausFileData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDoc = JsonDocument.Parse(values.ToArray());

                var root = jsonDoc.RootElement;

                if (root.TryGetProperty("query_status", out JsonElement queryStatusElement))
                {
                    string queryStatus = queryStatusElement.GetString() ?? string.Empty;

                    if (root.TryGetProperty("sha256_hash", out JsonElement sha256HashElement))
                    {
                        var jsonser = JsonSerializer.Deserialize<UrlhausFileResponse>(values.ToArray(), options);

                        if (jsonser == null)
                        {
                            _logger.LogWarning("❌ Получены пустые данные при десериализации URLhaus File");
                            return new ParsedUrlhausFileData { QueryStatus = queryStatus };
                        }

                        ParsedUrlhausFileData parsedUrlhausFileData = ToFlatModel(jsonser);

                        if (string.IsNullOrEmpty(parsedUrlhausFileData.QueryStatus))
                        {
                            parsedUrlhausFileData.QueryStatus = queryStatus;
                        }

                        return parsedUrlhausFileData;
                    }
                    else
                    {
                        _logger.LogWarning($"Нет результатов по URLhaus File");
                        return new ParsedUrlhausFileData { QueryStatus = queryStatus };
                    }
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON URLhaus File");
                    return new ParsedUrlhausFileData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON URLhaus File: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning($"⚠️ Задача отменена: {ex.Message}");
                return new ParsedUrlhausFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
        }

        public ParsedUrlhausFileData ToFlatModel(UrlhausFileResponse nested)
        {
            if (nested == null)
            {
                return new ParsedUrlhausFileData();
            }

            var flat = new ParsedUrlhausFileData
            {
                QueryStatus = nested.QueryStatus,
                Md5Hash = nested.Md5Hash,
                Sha256Hash = nested.Sha256Hash,
                FileType = nested.FileType,
                FileSize = nested.FileSize,
                Signature = nested.Signature,
                FirstSeen = nested.FirstSeen,
                LastSeen = nested.LastSeen,
                UrlCount = nested.UrlCount,
                UrlhausDownload = nested.UrlhausDownload,
                VirusTotal = nested.VirusTotal,
                Imphash = nested.Imphash,
                Ssdeep = nested.Ssdeep,
                Tlsh = nested.Tlsh,
                Magika = nested.Magika,
                Urls = nested.Urls?.Select(u => u.Url).ToList() ?? new List<string>()
            };

            return flat;
        }
    }
}
