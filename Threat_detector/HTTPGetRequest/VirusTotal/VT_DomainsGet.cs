using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.Extensions;

namespace Threat_detector.HTTPGetRequest.VirusTotal
{
    public class VT_DomainsGet
    {
        private readonly ILogger<VT_DomainsGet> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string ClientName = "Client_HTTP_VirusTotal_Url_Check";

        public VT_DomainsGet(ILogger<VT_DomainsGet> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> RequestMethod(string domain, CancellationToken cancellation)
        {
            if (string.IsNullOrEmpty(domain))
                return new ReadOnlyMemory<byte>();
            
            try
            {
                using HttpClient httpClient = _httpClientFactory.CreateClient(ClientName);

                HttpResponseMessage httpResponseMessage = await httpClient.GetAsync(domain.FormatedString()).ConfigureAwait(false);
                if (httpResponseMessage.IsSuccessStatusCode)
                {
                    ReadOnlyMemory<byte> readOnlyMemory = await httpResponseMessage.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                    if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                        return new ReadOnlyMemory<byte>();

                    return readOnlyMemory;
                }
                else
                    return new ReadOnlyMemory<byte>();
            }
            catch (HttpRequestException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ReadOnlyMemory<byte>();
            }
            catch (TaskCanceledException ex) when (!cancellation.IsCancellationRequested)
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
