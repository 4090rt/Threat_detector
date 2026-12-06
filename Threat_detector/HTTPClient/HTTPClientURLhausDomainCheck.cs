using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Polly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck;
using Threat_detector.Extensions;
using Threat_detector.JsonSettingsMap;

namespace Threat_detector.HTTPClient
{
    public class HTTPClientURLhausDomainCheck
    {
        private readonly ILogger<HTTPClientURLhausDomainCheck> _logger;

        public HTTPClientURLhausDomainCheck(ILogger<HTTPClientURLhausDomainCheck> logger) =>
            _logger = logger;

        public void Client_HTTP_URLhaus_Domain_Check(IServiceCollection serviceDescriptors)
        {
            try
            {
                var clientHttp = serviceDescriptors.AddHttpClient("Client_HTTP_URLhaus_Domain_Check", async client =>
                {
                    client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
                    client.DefaultRequestHeaders.AcceptEncoding.ParseAdd("zip, deflate, br");
                    client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");

                    client.Timeout = Timeout.InfiniteTimeSpan;

                    App app = await ReadAndDesJson.JsonCache<App>().ConfigureAwait(false);
                    string url = app.Configuration.URLhausURL.CheckedDomain.Domain.Url;
                    string key = app.Configuration.URLhausURL.CheckedDomain.Domain.AuthKey;

                    if (!string.IsNullOrEmpty(key))
                        client.DefaultRequestHeaders.Add("Auth-Key", key);

                    client.BaseAddress = new Uri(url.FormatedString());
                    client.DefaultRequestVersion = HttpVersion.Version20;
                    client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;
                }).
                AddPolicyHandler(Policy.TimeoutAsync<HttpResponseMessage>(
                    TimeSpan.FromSeconds(30),
                    Polly.Timeout.TimeoutStrategy.Pessimistic,
                    onTimeoutAsync: (context, timespan, task) =>
                    {
                        _logger.LogWarning($"Таймаут запроса к URLhaus после {timespan}");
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
                TimeSpan.FromMilliseconds(0, 100),
                onRetryAsync: async (outcome, timespan, retrycount, cpntext) =>
                {
                    _logger.LogWarning($"Повтор запроса к MetaDefender #{retrycount} через {timespan}");
                    await Task.CompletedTask;
                })).
                AddPolicyHandler(Policy.TimeoutAsync<HttpResponseMessage>(
                    TimeSpan.FromSeconds(20),
                    Polly.Timeout.TimeoutStrategy.Pessimistic,
                    onTimeoutAsync: (context, timespan, task) =>
                    {
                        _logger.LogWarning($"Таймаут запроса к URLhaus после {timespan}");
                        return Task.CompletedTask;
                    })).
                ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
                {
                    EnableMultipleHttp2Connections = true,

                    PooledConnectionIdleTimeout = TimeSpan.FromMinutes(10),
                    PooledConnectionLifetime = TimeSpan.FromMinutes(15),

                    AutomaticDecompression = DecompressionMethods.Deflate | DecompressionMethods.GZip | DecompressionMethods.Brotli,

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
