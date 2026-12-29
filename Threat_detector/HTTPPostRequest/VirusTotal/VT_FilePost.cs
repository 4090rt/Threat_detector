using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Net.Http.Headers;
using System.Text;
namespace Threat_detector.HTTPPostRequest.VirusTotal
{
    public class VT_FilePost
    {
        private readonly ILogger<VT_FilePost> _logger;
        private readonly IHttpClientFactory _httpClientFactory;
        private const string HTTP_Client = "Client_HTTP_VirusTotal_File_Check";

        public VT_FilePost(ILogger<VT_FilePost> logger, IHttpClientFactory httpClientFactory)
        {
            _logger = logger;
            _httpClientFactory = httpClientFactory;
        }

        public async Task<ReadOnlyMemory<byte>> PostRequest(ReadOnlyMemory<byte> filebytes, string filename, CancellationToken cancellationToken)
        {
            if (filebytes.Length == 0 || filebytes.IsEmpty)
                return new ReadOnlyMemory<byte>();
            try
            {
                HttpClient client = _httpClientFactory.CreateClient(HTTP_Client);

                using var content = new MultipartFormDataContent();
                var filecontent = new ByteArrayContent(filebytes.ToArray());
                filecontent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                content.Add(filecontent, "file", filename);

                using var request = new HttpRequestMessage(HttpMethod.Post, "files");

                HttpResponseMessage httpResponseMessage = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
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
