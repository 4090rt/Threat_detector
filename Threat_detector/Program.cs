using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Threat_detector;
using Threat_detector.ConsoleOutput;
using Threat_detector.ControllersProgram.DomainRequestData;
using Threat_detector.ControllersProgram.StartDomainCheck;
using Threat_detector.DataBase.CreateTables.CreateTableMetaDefender;
using Threat_detector.DataBase.CreateTables.CreateTablesURLHaus;
using Threat_detector.DataBase.CreateTables.CreateTablesVirusTotal;
using Threat_detector.DataBase.CreateTables.GeneralSourceTablesCreate;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.SelectRequest.ContainsRequest;
using Threat_detector.DatammModel.DataModelJsonLoggingSettings;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Extensions;
using Threat_detector.HTTPClient;
using Threat_detector.HTTPClient.DomainCheck;
using Threat_detector.HTTPClient.HostCheck;
using Threat_detector.HTTPGetRequest.MetaDefender;
using Threat_detector.HTTPGetRequest.VirusTotal;
using Threat_detector.HTTPPostRequest.URLhaus;
using Threat_detector.HTTPPostRequest.VirusTotal;
using Threat_detector.JsonSettingsMap;
using Threat_detector.Parsers.ParseDomainRequest;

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
        new HttpClientVirusTotalHostCheck(loggerFactory.CreateLogger<HttpClientVirusTotalHostCheck>()).Client_HTTP_VirusTotal_Host_Check(servise);
        new HTTPClientMetaDefenderHostCheck(loggerFactory.CreateLogger<HTTPClientMetaDefenderHostCheck>()).Client_HTTP_MetaDefender_Host_Check(servise);
        new HTTPClientURLhausHostCheck(loggerFactory.CreateLogger<HTTPClientURLhausHostCheck>()).Client_HTTP_URLhaus_Host_Check(servise);
        //Registration JsonParsers
        servise.AddTransient<ParseVirsutTotalDomain>();
        servise.AddTransient<ParseMetaDefenderDomain>();
        servise.AddTransient<ParseUrlhausDomain>();

        //RegistrationHttpRequest
        servise.AddTransient<MT_DomainsGet>();
        servise.AddTransient<VT_DomainsGet>();
        servise.AddTransient<UH_DomainPost>();
        servise.AddTransient<MT_HostGet>();
        servise.AddTransient<VT_HostGet>();
        servise.AddTransient<UH_HostPost>();
        servise.AddTransient<VT_HostPost>();

        //ControllersProgram
        servise.AddTransient<CheckDomain>();
        servise.AddTransient<DomainConsoleWriter>();

        //DataBase CreateTables
        servise.AddScoped<CreateTableMetaDefenderDomain>();
        servise.AddScoped<CreateTableVirusTotalDomains>();
        servise.AddScoped<CreateTableURLHausDomains>();

        //DataBase CreateGeneralTables
        servise.AddScoped<CrateDomainGeneral>();
        servise.AddScoped<InsertDomainGeneral>();
        servise.AddScoped<ContainsDomains>();
        servise.AddScoped<ControllerDomainData>();

        var serviceProvider = servise.BuildServiceProvider();

        var createVirusTotalTable = serviceProvider.GetRequiredService<CreateTableVirusTotalDomains>();
        await createVirusTotalTable.CreateTableMethod().ConfigureAwait(false);

        var createMetaDefenderTable = serviceProvider.GetRequiredService<CreateTableMetaDefenderDomain>();
        await createMetaDefenderTable.CreateTableMethod().ConfigureAwait(false);

        var createUrlhausTable = serviceProvider.GetRequiredService<CreateTableURLHausDomains>();
        await createUrlhausTable.CreateTableMethod().ConfigureAwait(false);

        var createDomainGeneralTable = serviceProvider.GetRequiredService<CrateDomainGeneral>();
        await createDomainGeneralTable.CreateTableMethod().ConfigureAwait(false);

        var chekeddomaindserivce = serviceProvider.GetRequiredService<CheckDomain>();
        var consoleWriter = serviceProvider.GetRequiredService<DomainConsoleWriter>();
        var testDomain = serviceProvider.GetRequiredService<ContainsDomains>();
        var controllerDomains = serviceProvider.GetRequiredService<ControllerDomainData>();

        try
        {
            var cts = new CancellationTokenSource();
            AllDomainSources allDomainSources = new AllDomainSources();
            _ = Task.Run(async () =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    string? input = await Console.In.ReadLineAsync().ConfigureAwait(false);
                    var stringnormalize = input.FormatedString();

                    if (stringnormalize == "/exit")
                    {
                        cts.Cancel();
                    }
                    else if (stringnormalize == "/domain")
                    {
                        var parts = input.Split(' ', StringSplitOptions.RemoveEmptyEntries);

                        if (parts.Length >= 2)
                        { 
                            string domain = parts[1];

                            var resultTest = await testDomain.SelectMethod(domain, cts.Token).ConfigureAwait(false);

                            Console.WriteLine($"Результа проверки данного домена уже есть в базе данных. Проверить еще раз? (y/n)");

                            string key = await Console.In.ReadLineAsync().ConfigureAwait(false);

                            if (key == "y")
                            {
                                var result = await chekeddomaindserivce.CheckDomainAsync(domain, cts.Token).ConfigureAwait(false);
                                consoleWriter.PrintAllSources(result);
                            }
                            else if (key == "n")
                            {
                                var dataAllSource = await controllerDomains.MappMethod(domain, cts.Token).ConfigureAwait(false);

                                ParsedDomainData parsedDomainVirusTotal = dataAllSource.a ?? new ParsedDomainData();
                                ParsedMetaDefenderData parsedMetaDefender = dataAllSource.b ?? new ParsedMetaDefenderData();
                                ParsedUrlhausData parsedURLHaus = dataAllSource.c ?? new ParsedUrlhausData();

                                allDomainSources = new AllDomainSources
                                {
                                    _arsedDomainData = parsedDomainVirusTotal,
                                    _arsedMetaDefenderData = parsedMetaDefender,
                                    _arsedUrlhausData = parsedURLHaus
                                };

                                 consoleWriter.PrintAllSources(allDomainSources);
                            }
                        }
                        else
                        {
                            _logger.LogWarning("⚠️ Укажите домен после команды: /domain example.com");
                        }
                    }
                }

            });
        }
        catch (Exception ex)
        {
            _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
        }   
    }
}