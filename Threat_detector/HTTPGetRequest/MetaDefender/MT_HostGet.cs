using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.Extensions;
using Threat_detector.HTTPPostRequest.URLhaus;

namespace Threat_detector.HTTPGetRequest.MetaDefender
{
    public class MT_HostGet
    {
        private readonly ILogger<MT_HostGet> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_MetaDefender_Host_Check";

        public MT_HostGet(ILogger<MT_HostGet> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> GetRequest(string host, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(host))
                return new ReadOnlyMemory<byte>();
            try
            {
                string formatedHost = host.FormatedString();
                string codedHost = Uri.EscapeDataString(formatedHost);

                using HttpClient client = _httpClientFactory.CreateClient(HTTP_Client);

                HttpResponseMessage httpResponseMessage = await client.GetAsync(codedHost, cancellationToken).ConfigureAwait(false);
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
