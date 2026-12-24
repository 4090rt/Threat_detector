using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Polly;
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck;
using Threat_detector.JsonSettingsMap;

namespace Threat_detector.HTTPClient.FileCheck
{
    public class HTTPClientMetadefenderFileCheck
    {
        private readonly ILogger<HTTPClientMetadefenderFileCheck> _logger;

        public HTTPClientMetadefenderFileCheck(ILogger<HTTPClientMetadefenderFileCheck> logger)
        {
            _logger = logger;
        }

        public void Client_HTTP_MetaDefender_File_Check(IServiceCollection serviceDescriptors)
        {
            try
            {
                var client = serviceDescriptors.AddHttpClient("Client_HTTP_MetaDefender_File_Check", async clienthttp =>
                {
                    clienthttp.DefaultRequestHeaders.AcceptEncoding.ParseAdd("zip, deflate, br");
                    clienthttp.DefaultRequestHeaders.Accept.ParseAdd("application/json");
                    clienthttp.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla / 5.0(Windows NT 10.0; Win64; x64) AppleWebKit / 537.36");

                    clienthttp.Timeout = TimeSpan.FromSeconds(30);

                    App app = await ReadAndDesJson.JsonCache<App>().ConfigureAwait(false);
                    string url = app.Configuration.MetaDefenderURL.CheckFile.File;
                    string key = app.Configuration.MetaDefenderURL.CheckFile.AuthKey;

                    if (!string.IsNullOrEmpty(url))
                        clienthttp.BaseAddress = new Uri(url);
                    if (!string.IsNullOrEmpty(key))
                        clienthttp.DefaultRequestHeaders.Add("apikey", key);

                    clienthttp.DefaultRequestVersion = HttpVersion.Version20;
                    clienthttp.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;
                }).
                AddPolicyHandler(Policy.TimeoutAsync<HttpResponseMessage>(
                    TimeSpan.FromSeconds(30),
                    Polly.Timeout.TimeoutStrategy.Pessimistic,
                    onTimeoutAsync: (context, timespan, task) =>
                    {
                        _logger.LogWarning($"Таймаут запроса к MetaDefender после {timespan}");
                        return Task.CompletedTask;
                    })).
                AddTransientHttpErrorPolicy(polly => polly.CircuitBreakerAsync(
                    handledEventsAllowedBeforeBreaking: 5,
                    durationOfBreak: TimeSpan.FromSeconds(60),
                    onBreak: (outcome, timespan) =>
                    {
                        _logger.LogWarning($"Circuit открыт на {timespan}");
                    },
                    onHalfOpen: () =>
                    {
                        _logger.LogWarning("Circuit half-open");
                    },
                    onReset: () =>
                    {
                        _logger.LogWarning("Circuit reset");
                    })).
                AddTransientHttpErrorPolicy(policy => policy.WaitAndRetryAsync(3, retrycount =>
                    TimeSpan.FromSeconds(Math.Pow(2, retrycount)) +
                    TimeSpan.FromMilliseconds(Random.Shared.Next(0, 100)),
                     onRetryAsync: async (outcome, timespan, retrycount, context) =>
                     {
                         _logger.LogWarning($"Повтор запроса к MetaDefender #{retrycount} через {timespan}");
                         await Task.CompletedTask;
                     })).
                 ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler()
                 {
                     EnableMultipleHttp2Connections = true,

                     PooledConnectionLifetime = TimeSpan.FromMinutes(15),
                     PooledConnectionIdleTimeout = TimeSpan.FromMinutes(10),

                     AutomaticDecompression = DecompressionMethods.Brotli | DecompressionMethods.GZip | DecompressionMethods.Deflate,

                     UseCookies = false,
                     UseProxy = false,

                     AllowAutoRedirect = true,
                     MaxAutomaticRedirections = 10,
                     MaxConnectionsPerServer = 10
                 });
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
        }
    }
}
