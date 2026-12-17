using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Polly;
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck;
using Threat_detector.Extensions;
using Threat_detector.JsonSettingsMap;

namespace Threat_detector.HTTPClient.HostCheck
{
    public class HTTPClientMetaDefenderHostCheck
    {
        private readonly ILogger<HTTPClientMetaDefenderHostCheck> _logger;

        public HTTPClientMetaDefenderHostCheck(ILogger<HTTPClientMetaDefenderHostCheck> logger)
        {
            _logger = logger;
        }

        public async Task Client_HTTP_MetaDefender_Host_Check(IServiceCollection serviceDescriptors)
        {
            try
            {
                var client = serviceDescriptors.AddHttpClient("Client_HTTP_MetaDefender_Host_Check", async client =>
                {
                    client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
                    client.DefaultRequestHeaders.AcceptEncoding.ParseAdd("zip, deflate, br");
                    client.DefaultRequestHeaders.Accept.ParseAdd("application/json");

                    client.Timeout = TimeSpan.FromSeconds(30);

                    App app = await ReadAndDesJson.JsonCache<App>().ConfigureAwait(false);
                    string url = app.Configuration.MetaDefenderURL.CheckUrl.Url;
                    string key = app.Configuration.MetaDefenderURL.CheckUrl.AuthKey;

                    client.BaseAddress = new Uri(url.FormatedString());
                    if (!string.IsNullOrEmpty(key))
                        client.DefaultRequestHeaders.Add("apikey", key);

                    client.DefaultRequestVersion = HttpVersion.Version20;
                    client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;
                }).
                AddPolicyHandler(Policy.TimeoutAsync<HttpResponseMessage>(
                    TimeSpan.FromSeconds(30),
                    Polly.Timeout.TimeoutStrategy.Pessimistic,
                    onTimeoutAsync: (content, timespan, task) =>
                    {
                        _logger.LogWarning($"Таймаут запроса к MetaDefender после {timespan}");
                        return Task.CompletedTask;
                    })).
                AddTransientHttpErrorPolicy(polly => polly.CircuitBreakerAsync(
                    handledEventsAllowedBeforeBreaking: 5,
                    durationOfBreak: TimeSpan.FromSeconds(60),
                    onHalfOpen: () =>
                    {
                        _logger.LogWarning("Circuit half-open");
                    },
                    onBreak: (outcome, timespan) =>
                    {
                        _logger.LogWarning($"Circuit открыт на {timespan}");
                    },
                    onReset: () =>
                    {
                        _logger.LogWarning("Circuit reset");
                    })).
                AddTransientHttpErrorPolicy(policy => policy.WaitAndRetryAsync(3, retrycount =>
                TimeSpan.FromSeconds(Math.Pow(2, retrycount)) +
                TimeSpan.FromMilliseconds(Random.Shared.Next(0, 100)),
                onRetryAsync: async (outcome, timespan, retrycount, cpntext) =>
                {
                    _logger.LogWarning($"Повтор запроса к MetaDefender #{retrycount} через {timespan}");
                    await Task.CompletedTask;
                })).
                ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler()
                {
                    EnableMultipleHttp2Connections = true,

                    PooledConnectionIdleTimeout = TimeSpan.FromMinutes(10),
                    PooledConnectionLifetime = TimeSpan.FromMinutes(15),

                    AutomaticDecompression = DecompressionMethods.Brotli | DecompressionMethods.Deflate | DecompressionMethods.GZip,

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
