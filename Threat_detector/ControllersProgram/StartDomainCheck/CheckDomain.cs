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

        public async Task<AllDomainSources> CheckDomainAsync(string domain, CancellationToken cancellationToken)
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            { 
                //Requests
                Task<ReadOnlyMemory<byte>> taskedVirusTotalCheck = _vT_DomainsGet.RequestMethod(domain, cts.Token);
                Task<ReadOnlyMemory<byte>> taskedMetaDefenderCheck = _mT_DomainsGet.RequestMethod(domain, cts.Token);
                Task<ReadOnlyMemory<byte>> taskedUrlhausCheck = _uH_DomainPost.RequestMethod(domain, cts.Token);

                await Task.WhenAll(taskedVirusTotalCheck, taskedMetaDefenderCheck, taskedUrlhausCheck).ConfigureAwait(false);

                var virusTotalResponse = await taskedVirusTotalCheck;
                var metaDefenderResponse = await taskedMetaDefenderCheck;
                var urlhausResponse = await taskedUrlhausCheck;

                //Parsing
                Task<ParsedDomainData> taskedVirusTOtalParsing = _parseVirsutTotalDomain.ParseMethod(virusTotalResponse, cts.Token);
                Task< ParsedMetaDefenderData> taskedMetaDefenderParsing = _parseMetaDefenderDomain.ParseMethod(metaDefenderResponse, cts.Token);
                Task< ParsedUrlhausData> taskedUrlhausParsing = _parseUrlhausDomain.ParseMethod(urlhausResponse, cts.Token);

                await Task.WhenAll(taskedVirusTOtalParsing, taskedMetaDefenderParsing, taskedUrlhausParsing).ConfigureAwait(false);

                var parsedDomainData = await taskedVirusTOtalParsing;
                var parsedMetaDefenderData = await taskedMetaDefenderParsing;
                var parsedUrlhausData = await taskedUrlhausParsing;

                //SaveBD
                Task<long?>taskedVirusTotalSave = _insertVirsutTotalDomain.InsertMethod(parsedDomainData, cts.Token);
                Task<long?>taskedMetaDefenderSave = _insertMetaDefenderDomain.InsertMethod(parsedMetaDefenderData, cts.Token);
                Task<long?>taskedUrlhausSave = _insertURLHausDomain.InsertMethod(parsedUrlhausData, cts.Token);

                await Task.WhenAll(taskedVirusTotalSave, taskedMetaDefenderSave, taskedUrlhausSave).ConfigureAwait(false);

                long? virusTotalSaveResult = await taskedVirusTotalSave;
                long? metaDefenderSaveResult = await taskedMetaDefenderSave;
                long? urlhausSaveResult = await taskedUrlhausSave;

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
