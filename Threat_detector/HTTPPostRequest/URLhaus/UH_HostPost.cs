using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Threat_detector.Extensions;

namespace Threat_detector.HTTPPostRequest.URLhaus
{
    public class UH_HostPost
    {
        private readonly ILogger<UH_HostPost> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_URLhaus_Host_Check";

        public UH_HostPost(ILogger<UH_HostPost> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> PostRequest(string url, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(url))
                return new ReadOnlyMemory<byte>();
            try
            {
                string fprmatedstring = url.FormatedString();

                using HttpClient client = _httpClientFactory.CreateClient(HTTP_Client);

                var json = JsonSerializer.Serialize(fprmatedstring, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });

                StringContent content = new StringContent(json, Encoding.UTF8, "application/json");

                var options = new HttpRequestMessage(HttpMethod.Post, fprmatedstring);

                options.Content = content;

                HttpResponseMessage httpResponseMessage = await client.SendAsync(options, cancellationToken).ConfigureAwait(false);
                if (httpResponseMessage.IsSuccessStatusCode)
                {
                    ReadOnlyMemory<byte> readOnlyMemory = await httpResponseMessage.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                    if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                        return new ReadOnlyMemory<byte>();
                    else
                        return readOnlyMemory;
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
