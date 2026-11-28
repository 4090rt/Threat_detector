using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Threat_detector.DataModelJsonLoggingSettings;
using Threat_detector.JsonSettingsMap;
using Threat_detector;
using Threat_detector.Extensions;
using Threat_detector.HTTPClient;

class Program
{
    private static Microsoft.Extensions.Logging.ILogger<Program> _logger;
    public static async Task Main(string[] args)
    {
        using var loggerFactory = LoggerFactory.Create(builder =>
        {
            builder.AddConsole();
        });

        var servise = new ServiceCollection();

        Logging jsonLogging = await ReadAndDesJson.JsonCache<Logging>().ConfigureAwait(false);
        string Default = jsonLogging.LogLevel.Default;

        servise.AddLogging(build =>
        {
            build.AddConsole();
            build.SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Debug);
            build.AddFilter("Microsoft", Default.ParseLogLevel());
        });

        //Registration HttpClientSettings
        new HttpClientVirusTotalDomain(loggerFactory.CreateLogger<HttpClientVirusTotalDomain>()).Client_HTTP_VirusTotal_Url_Check(servise);
        new HTTPClientMetaDefenderDomainCheck(loggerFactory.CreateLogger<HTTPClientMetaDefenderDomainCheck>()).Client_HTTP_MetaDefender_Domain_Check(servise);
        new HTTPClientURLhausDomainCheck(loggerFactory.CreateLogger<HTTPClientURLhausDomainCheck>()).Client_HTTP_URLhaus_Domain_Check(servise);
        //Registration JsonParsers

        //RegistrationHttpRequest
    }
}