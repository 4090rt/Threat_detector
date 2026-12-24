using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.ControllersProgram.DomainCheckSaveControler;
using Threat_detector.ControllersProgram.MainTableSave;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.HTTPGetRequest.MetaDefender;
using Threat_detector.HTTPGetRequest.VirusTotal;
using Threat_detector.HTTPPostRequest.URLhaus;
using Threat_detector.Parsers.ParseDomainRequest;

namespace Threat_detector.ControllersProgram.StartDomainCheck
{
    public class CheckDomain
    {
        private readonly ILogger<CheckDomain> _logger;
        //resuests
        private readonly VT_DomainsGet _vT_DomainsGet;
        private readonly MT_DomainsGet _mT_DomainsGet;
        private readonly UH_DomainPost _uH_DomainPost;
        //parsers
        private readonly ParseVirsutTotalDomain _parseVirsutTotalDomain;
        private readonly ParseMetaDefenderDomain _parseMetaDefenderDomain;
        private readonly ParseUrlhausDomain _parseUrlhausDomain;
        //DataBase
        private readonly InsertMetaDefenderDomain _insertMetaDefenderDomain;
        private readonly InsertVirsutTotalDomain _insertVirsutTotalDomain;
        private readonly InsertURLHausDomain _insertURLHausDomain;
        private readonly SaveDomain _insertDomainGeneral;
        private readonly SaveMain _saveMain;


        public CheckDomain(ILogger<CheckDomain> logger, VT_DomainsGet vT_DomainsGet, MT_DomainsGet mT_DomainsGet, UH_DomainPost uH_DomainPost,
        ParseVirsutTotalDomain parseVirsutTotalDomain, ParseMetaDefenderDomain parseMetaDefenderDomain, ParseUrlhausDomain parseUrlhausDomain, 
        InsertMetaDefenderDomain insertMetaDefenderDomain, InsertVirsutTotalDomain insertVirsutTotalDomain, InsertURLHausDomain insertURLHausDomain,
        SaveDomain insertDomainGeneral, SaveMain saveMain)
        {
            _logger = logger;

            _vT_DomainsGet = vT_DomainsGet;
            _mT_DomainsGet = mT_DomainsGet;
            _uH_DomainPost = uH_DomainPost;

            _parseVirsutTotalDomain = parseVirsutTotalDomain;
            _parseMetaDefenderDomain = parseMetaDefenderDomain;
            _parseUrlhausDomain = parseUrlhausDomain;

            _insertMetaDefenderDomain = insertMetaDefenderDomain;
            _insertVirsutTotalDomain = insertVirsutTotalDomain;
            _insertURLHausDomain = insertURLHausDomain;
            _insertDomainGeneral = insertDomainGeneral;
            _saveMain = saveMain;
        }

        static async Task<ReadOnlyMemory<byte>?> SafeAsync(Task<ReadOnlyMemory<byte>> task, string sourceName, ILogger logger)
        {
            try
            {
                return await task.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (task.IsCanceled)
            {
                logger.LogWarning("{Source}: отменено", sourceName);
                return null;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "{Source}: ошибка запроса", sourceName);
                return null;
            }
        }

        static async Task<T?> SafeAsync<T>(Task<T> task, string sourceName, ILogger logger)
        {
            try
            {
                return await task.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (task.IsCanceled)
            {
                logger.LogWarning("{Source}: отменено", sourceName);
                return default;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "{Source}: ошибка", sourceName);
                return default;
            }
        }

        public async Task<AllDomainSources> CheckDomainAsync(string domain, CancellationToken cancellationToken)
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            { 
                //Requests
                Task<ReadOnlyMemory<byte>> taskedVirusTotalCheck = _vT_DomainsGet.RequestMethod(domain, cts.Token);
                Task<ReadOnlyMemory<byte>> taskedMetaDefenderCheck = _mT_DomainsGet.RequestMethod(domain, cts.Token);
                Task<ReadOnlyMemory<byte>> taskedUrlhausCheck = _uH_DomainPost.RequestMethod(domain, cts.Token);

                var vtTaskSafe = SafeAsync(taskedVirusTotalCheck, "VirusTotal", _logger);
                var mdTaskSafe = SafeAsync(taskedMetaDefenderCheck, "MetaDefender", _logger);
                var uhTaskSafe = SafeAsync(taskedUrlhausCheck, "URLhaus", _logger);

                await Task.WhenAll(vtTaskSafe, mdTaskSafe, uhTaskSafe).ConfigureAwait(false);

                var virusTotalResponse = await vtTaskSafe;
                var metaDefenderResponse = await mdTaskSafe;
                var urlhausResponse = await uhTaskSafe;

                //Parsing
                Task<ParsedDomainData> taskedVirusTOtalParsing = _parseVirsutTotalDomain.ParseMethod(virusTotalResponse ?? new ReadOnlyMemory<byte>(), cts.Token);
                Task<ParsedMetaDefenderData> taskedMetaDefenderParsing = _parseMetaDefenderDomain.ParseMethod(metaDefenderResponse ?? new ReadOnlyMemory<byte>(), cts.Token);
                Task<ParsedUrlhausData> taskedUrlhausParsing = _parseUrlhausDomain.ParseMethod(urlhausResponse ?? new ReadOnlyMemory<byte>(), cts.Token);

                var vtParseSafe = SafeAsync(taskedVirusTOtalParsing, "VirusTotal Parsing", _logger);
                var mdParseSafe = SafeAsync(taskedMetaDefenderParsing, "MetaDefender Parsing", _logger);
                var uhParseSafe = SafeAsync(taskedUrlhausParsing, "URLhaus Parsing", _logger);

                await Task.WhenAll(vtParseSafe, mdParseSafe, uhParseSafe).ConfigureAwait(false);

                var parsedDomainData = await vtParseSafe;
                var parsedMetaDefenderData = await mdParseSafe;
                var parsedUrlhausData = await uhParseSafe;

                //SaveBD
                Task<long?> taskedVirusTotalSave = _insertVirsutTotalDomain.InsertMethod(parsedDomainData, cts.Token);
                Task<long?> taskedMetaDefenderSave = _insertMetaDefenderDomain.InsertMethod(parsedMetaDefenderData, cts.Token);
                Task<long?> taskedUrlhausSave = _insertURLHausDomain.InsertMethod(parsedUrlhausData, cts.Token);

                var vtSaveSafe = SafeAsync(taskedVirusTotalSave, "VirusTotal Save", _logger);
                var mdSaveSafe = SafeAsync(taskedMetaDefenderSave, "MetaDefender Save", _logger);
                var uhSaveSafe = SafeAsync(taskedUrlhausSave, "URLhaus Save", _logger);

                await Task.WhenAll(vtSaveSafe, mdSaveSafe, uhSaveSafe).ConfigureAwait(false);

                long? virusTotalSaveResult = await vtSaveSafe;
                long? metaDefenderSaveResult = await mdSaveSafe;
                long? urlhausSaveResult = await uhSaveSafe;

                long? domaingeneral = await _insertDomainGeneral.MethodSaveControler(domain, virusTotalSaveResult ?? 0, metaDefenderSaveResult ?? 0, urlhausSaveResult ?? 0, cts.Token).ConfigureAwait(false);

                bool exec = await _saveMain.SaveMethod("domain", domain, domaingeneral ?? 0, 0, 0,cts.Token).ConfigureAwait(false);
                if (exec)
                    _logger.LogInformation("Данные успешно добавлены");

                var parsedDomainDataAllSources = new AllDomainSources
                {
                    _arsedDomainData = parsedDomainData,
                    _arsedMetaDefenderData = parsedMetaDefenderData,
                    _arsedUrlhausData = parsedUrlhausData
                };
                return parsedDomainDataAllSources;
            }
            catch (Exception ex)
            {
                _logger.LogError("An error occurred while checking the domain: {Domain}", domain);
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new AllDomainSources();
            }
        }
    }
}
