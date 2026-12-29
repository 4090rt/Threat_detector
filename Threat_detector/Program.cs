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
using Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DataBase.SelectRequest.ContainsRequest;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.DataBase.SelectRequest.SelectURLs;
using Threat_detector.ControllersProgram.SourceRequestController;
using Threat_detector.DatammModel.DataModelJsonLoggingSettings;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Extensions;
using Threat_detector.HTTPClient;
using Threat_detector.HTTPClient.DomainCheck;
using Threat_detector.HTTPClient.HostCheck;
using Threat_detector.HTTPClient.FileCheck;
using Threat_detector.HTTPGetRequest.MetaDefender;
using Threat_detector.HTTPGetRequest.VirusTotal;
using Threat_detector.HTTPPostRequest.URLhaus;
using Threat_detector.HTTPPostRequest.VirusTotal;
using Threat_detector.JsonSettingsMap;
using Threat_detector.Parsers.ParseFileRequest;
using Threat_detector.Parsers.ParseFileRequest.ParsePostIDRequest;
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
        new HTTPClientVirusTotalFileCheck(loggerFactory.CreateLogger<HTTPClientVirusTotalFileCheck>()).Client_HTTP_VirusTotal_File_Check(servise);
        new HTTPClientMetadefenderFileCheck(loggerFactory.CreateLogger<HTTPClientMetadefenderFileCheck>()).Client_HTTP_MetaDefender_File_Check(servise);
        new HTTPClientURLHausFileCheck(loggerFactory.CreateLogger<HTTPClientURLHausFileCheck>()).Client_HTTP_URLHaus_File_Check(servise);
        //Registration JsonParsers
        servise.AddTransient<ParseVirsutTotalDomain>();
        servise.AddTransient<ParseMetaDefenderDomain>();
        servise.AddTransient<ParseUrlhausDomain>();
        servise.AddTransient<ParsedVirusTotalFile>();
        servise.AddTransient<ParsedMetaDefenderFile>();
        servise.AddTransient<ParsedURLHausFile>();
        servise.AddTransient<ParsedVirusTotalFilePost>();
        servise.AddTransient<ParsedMetadefenderFilePost>();

        //RegistrationHttpRequest
        servise.AddTransient<MT_DomainsGet>();
        servise.AddTransient<VT_DomainsGet>();
        servise.AddTransient<UH_DomainPost>();
        servise.AddTransient<MT_URLGet>();
        servise.AddTransient<VT_UrlGet>();
        servise.AddTransient<UH_URLPost>();
        servise.AddTransient<VT_HostPost>();

        //ControllersProgram
        servise.AddTransient<CheckDomain>();
        servise.AddTransient<CheckURL>();
        servise.AddTransient<DomainConsoleWriter>();
        servise.AddTransient<UrlConsoleWriter>();
        servise.AddTransient<CheckURL>();

        //DataBase CreateTables
        servise.AddScoped<CreateTableMetaDefenderDomain>();
        servise.AddScoped<CreateTableVirusTotalDomains>();
        servise.AddScoped<CreateTableURLHausDomains>();
        servise.AddScoped<CreateTableVirusTotalURL>();
        servise.AddScoped<CreateTableMetaDefenderURL>();
        servise.AddScoped<CreateTableURLHausDomains>();
        servise.AddScoped<CreateMetaDefenderFile>();
        servise.AddScoped<CreateTableURLHausFile>();
        servise.AddScoped<CreateTableVirusTotalFile>();

        //DataBase CreateGeneralTables
        servise.AddScoped<CrateDomainGeneral>();
        servise.AddScoped<InsertDomainGeneral>();
        servise.AddScoped<CreateUrlGeneral>();
        servise.AddScoped<InsertUrlGeneral>();
        servise.AddScoped<ContainsDomains>();
        servise.AddScoped<ControllerDomainData>();
        servise.AddScoped<SelectURLV>();
        servise.AddScoped<SelectURLM>();
        servise.AddScoped<SelectURLU>();
        servise.AddScoped<SelectURLs>();
        servise.AddScoped<ControllerUrlData>();
        servise.AddScoped<CreateFileGeneral>();

        //DataBase InsertRequests URL
        servise.AddTransient<InsertMetadefenderURL>();
        servise.AddTransient<InsertVirusTotalRequestURL>();
        servise.AddTransient<InsertRequestURLHausUrl>();
        servise.AddScoped<ContainsURLs>();

        var serviceProvider = servise.BuildServiceProvider();

        var createVirusTotalTable = serviceProvider.GetRequiredService<CreateTableVirusTotalDomains>();
        await createVirusTotalTable.CreateTableMethod().ConfigureAwait(false);

        var createMetaDefenderTable = serviceProvider.GetRequiredService<CreateTableMetaDefenderDomain>();
        await createMetaDefenderTable.CreateTableMethod().ConfigureAwait(false);

        var createUrlhausTable = serviceProvider.GetRequiredService<CreateTableURLHausDomains>();
        await createUrlhausTable.CreateTableMethod().ConfigureAwait(false);

        var createUrlhausTableurl = serviceProvider.GetRequiredService<CreateTableURLHausDomains>();
        await createUrlhausTableurl.CreateTableMethod().ConfigureAwait(false);

        var createMetaDefenderTableurl = serviceProvider.GetRequiredService<CreateTableURLHausDomains>();
        await createMetaDefenderTableurl.CreateTableMethod().ConfigureAwait(false);

        var createVirusTotalTableurl = serviceProvider.GetRequiredService<CreateTableURLHausDomains>();
        await createVirusTotalTableurl.CreateTableMethod().ConfigureAwait(false);

        var createDomainGeneralTable = serviceProvider.GetRequiredService<CrateDomainGeneral>();
        await createDomainGeneralTable.CreateTableMethod().ConfigureAwait(false);

        var createURLGeneralTable = serviceProvider.GetRequiredService<CreateUrlGeneral>();
        await createURLGeneralTable.CreateTableMthod().ConfigureAwait(false); ;

        var createVirusTotalTableFile = serviceProvider.GetRequiredService<CreateTableVirusTotalFile>();
        await createVirusTotalTableFile.CreateMethod().ConfigureAwait(false);

        var createMetaDefenderTableMethod = serviceProvider.GetRequiredService<CreateMetaDefenderFile>();
        await createMetaDefenderTableMethod.CreateMethod().ConfigureAwait(false);

        var createURLHausTableMethod = serviceProvider.GetRequiredService<CreateTableURLHausFile>();
        await createURLHausTableMethod.CreateMethod().ConfigureAwait(false);

        var createFileGeneral = serviceProvider.GetRequiredService<CreateFileGeneral>();
        await createDomainGeneralTable.CreateTableMethod().ConfigureAwait(false);


        var chekeddomaindserivce = serviceProvider.GetRequiredService<CheckDomain>();
        var chekedurlservice = serviceProvider.GetRequiredService<CheckURL>();

        var consoleWriter = serviceProvider.GetRequiredService<DomainConsoleWriter>();
        var urlConsoleWriter = serviceProvider.GetRequiredService<UrlConsoleWriter>();
        var testDomain = serviceProvider.GetRequiredService<ContainsDomains>();
        var controllerDomains = serviceProvider.GetRequiredService<ControllerDomainData>();
        var controllerUrls = serviceProvider.GetRequiredService<ControllerUrlData>();
        var testURL = serviceProvider.GetRequiredService<ContainsURLs>();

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

                            bool resultTest = await testDomain.SelectMethod(domain, cts.Token).ConfigureAwait(false);

                            if (resultTest)
                            {
                                Console.WriteLine($"Результа проверки данного домена уже есть в базе данных. Проверить еще раз? (y/n)");
                                string key = await Console.In.ReadLineAsync().ConfigureAwait(false);

                                if (key == "y")
                                {
                                    var result1 = await chekeddomaindserivce.CheckDomainAsync(domain, cts.Token).ConfigureAwait(false);
                                    consoleWriter.PrintAllSources(result1);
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
                            var result2 = await chekeddomaindserivce.CheckDomainAsync(domain, cts.Token).ConfigureAwait(false);
                            consoleWriter.PrintAllSources(result2);
                        }
                        else
                        {
                            _logger.LogWarning("⚠️ Укажите домен после команды: /domain example.com");
                        }
                    }
                    else if (stringnormalize == "/url")
                    {   
                        var parts = stringnormalize.Split(' ', StringSplitOptions.RemoveEmptyEntries);

                        if (parts.Length >= 2)
                        {
                            string url = parts[1];

                            bool result = await testURL.SelectMethod(url, cts.Token).ConfigureAwait(false);
                            if (result)
                            {
                                Console.WriteLine($"Результат проверки данного URL уже есть в базе данных. Проверить еще раз? (y/n)");
                                string key = await Console.In.ReadLineAsync().ConfigureAwait(false);

                                if (key == "y")
                                {
                                    var resultcheck = await chekedurlservice.CheckURLAsync(url, cts.Token).ConfigureAwait(false);
                                    urlConsoleWriter.PrintAllSources(resultcheck);
                                }
                                else if (key == "n")
                                {
                                    var cached = await controllerUrls.MappMethod(url, cts.Token).ConfigureAwait(false);
                                    var allUrlSources = new AllUrlSources
                                    {
                                        _parsedVirusTotalUrlData = cached.a ?? new ParsedVirusTotalUrlData(),
                                        _parsedMetaDefenderUrlData = cached.b ?? new ParsedMetaDefenderUrlData(),
                                        _parsedUrlhausUrlData = cached.c ?? new ParsedUrlhausUrlData()
                                    };
                                    urlConsoleWriter.PrintAllSources(allUrlSources);
                                }
                            }
                            else
                            {
                                var resultcheck = await chekedurlservice.CheckURLAsync(url, cts.Token).ConfigureAwait(false);
                                urlConsoleWriter.PrintAllSources(resultcheck);
                            }
                        }
                        else
                        {
                            _logger.LogWarning("⚠️ Укажите URL после команды: /url https://example.com");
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