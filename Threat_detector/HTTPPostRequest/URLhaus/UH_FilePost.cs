using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;

namespace Threat_detector.HTTPPostRequest.URLhaus
{
    public class UH_FilePost
    {
        private readonly ILogger<UH_FilePost> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_URLHaus_File_Check";

        public UH_FilePost(ILogger<UH_FilePost> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> PostRequest(string hexstring, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(hexstring))
                return new ReadOnlyMemory<byte>();
            try
            {
                HttpClient httpClient = _httpClientFactory.CreateClient(HTTP_Client);

                var form = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["sha256_hash"] = hexstring
                });

                using var options = new HttpRequestMessage(HttpMethod.Post, "");

                options.Content = form;

                HttpResponseMessage httpResponseMessage = await httpClient.SendAsync(options,cancellationToken).ConfigureAwait(false);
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
