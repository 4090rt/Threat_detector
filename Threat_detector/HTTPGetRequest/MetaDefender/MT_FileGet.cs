using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.HTTPGetRequest.VirusTotal;

namespace Threat_detector.HTTPGetRequest.MetaDefender
{
    public class MT_FileGet
    {
        private readonly ILogger<MT_FileGet> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_MetaDefender_File_Check";

        public MT_FileGet(ILogger<MT_FileGet> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> GetRequest(string id, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(id))
                return new ReadOnlyMemory<byte>();
            try
            {
                HttpClient client = _httpClientFactory.CreateClient(HTTP_Client);

                HttpResponseMessage httpResponseMessage = await client.GetAsync(id, cancellationToken).ConfigureAwait(false);
                if (httpResponseMessage.IsSuccessStatusCode)
                {
                    ReadOnlyMemory<byte> readOnlyMemory = await httpResponseMessage.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                    if (readOnlyMemory.Length != 0 && !readOnlyMemory.IsEmpty)
                        return readOnlyMemory;
                    else
                        return new ReadOnlyMemory<byte>();
                }
                return new ReadOnlyMemory<byte>();
            }
            catch (HttpRequestException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ReadOnlyMemory<byte>();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ReadOnlyMemory<byte>();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ReadOnlyMemory<byte>();
            }
        }
    }
}
