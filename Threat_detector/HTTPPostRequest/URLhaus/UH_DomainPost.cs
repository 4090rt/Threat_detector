using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.Extensions;
using Threat_detector.HTTPGetRequest.MetaDefender;

namespace Threat_detector.HTTPPostRequest.URLhaus
{
    public class UH_DomainPost
    {
        private readonly ILogger<UH_DomainPost> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_URLhaus_Domain_Check";

        public UH_DomainPost(ILogger<UH_DomainPost> logger, IHttpClientFactory httpClientFactory)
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
                using HttpClient httpclient =  _httpClientFactory.CreateClient(HTTP_Client);

                var options = new HttpRequestMessage(HttpMethod.Post, domain.FormatedString());

                var json = JsonSerializer.Serialize(domain, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });

                var stringContent = new StringContent(json, Encoding.UTF8, "application/json");

                options.Content = stringContent;

                HttpResponseMessage httpResponseMessage = await httpclient.SendAsync(options, cancellation).ConfigureAwait(false);
                if (httpResponseMessage.IsSuccessStatusCode)
                {
                    ReadOnlyMemory<byte> readOnlyMemory = await httpResponseMessage.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                    if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                        return new ReadOnlyMemory<byte>();

                    return readOnlyMemory;
                }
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
