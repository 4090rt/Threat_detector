using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.ControllersProgram.DomainCheckSaveControler;
using Threat_detector.ControllersProgram.MainTableSave;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.HTTPGetRequest.MetaDefender;
using Threat_detector.HTTPGetRequest.VirusTotal;
using Threat_detector.HTTPPostRequest.URLhaus;
using Threat_detector.Parsers.ParseHostRequest;

namespace Threat_detector.ControllersProgram.StartDomainCheck
{
    public class CheckURL
    {
        private readonly ILogger<CheckURL> _logger;

        //Requests
        private readonly MT_URLGet _mT_URLGet;
        private readonly VT_UrlGet _vT_UrlGet;
        private readonly UH_URLPost _uH_URLPost;
        //Parsers
        private readonly ParsedMetaDefenderURL _parsedMetaDefender;
        private readonly ParsedURLHausURL _parsedURLHausURL;
        private readonly ParsedVirusTotalURL _parsedVirusTotalURL;
        //DataBase
        private readonly InsertMetadefenderURL _insertMetadefender;
        private readonly InsertVirusTotalRequestURL _insertVirusTotalRequestURL;
        private readonly InsertRequestURLHausUrl _insertRequestURLHausUrl;
        private readonly InsertUrlGeneral _insertUrlGeneral;
        private readonly SaveMain _saveMain;

        public CheckURL(ILogger<CheckURL> logger, MT_URLGet mT_URLGet, VT_UrlGet vT_UrlGet, UH_URLPost uH_URLPost,
        ParsedMetaDefenderURL parsedMetaDefender,
        ParsedURLHausURL parsedURLHausURL, ParsedVirusTotalURL parsedVirusTotalURL,
        InsertMetadefenderURL insertMetadefender,
        InsertVirusTotalRequestURL insertVirusTotalRequestURL,
        InsertRequestURLHausUrl insertRequestURLHausUrl,
        InsertUrlGeneral insertUrlGeneral,
        SaveMain saveMain)
        { 
            _logger = logger;
            _mT_URLGet = mT_URLGet;
            _vT_UrlGet = vT_UrlGet;
            _uH_URLPost = uH_URLPost;

            _parsedMetaDefender = parsedMetaDefender;
            _parsedURLHausURL = parsedURLHausURL;
            _parsedVirusTotalURL = parsedVirusTotalURL;

            _insertMetadefender = insertMetadefender;
            _insertVirusTotalRequestURL = insertVirusTotalRequestURL;
            _insertRequestURLHausUrl = insertRequestURLHausUrl;
            _insertUrlGeneral = insertUrlGeneral;
            _saveMain = saveMain;
        }

        static async Task<ReadOnlyMemory<byte>> SafeAsync(Task<ReadOnlyMemory<byte>> task, string sourceName, ILogger logger)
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

        public async Task<AllUrlSources> CheckURLAsync(string url, CancellationToken cancellationToken)
        {
            AllUrlSources allUrlSources = null;
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            {
                Task<ReadOnlyMemory<byte>> taskGet_MT = _mT_URLGet.GetRequest(url, cancellationToken);
                Task<ReadOnlyMemory<byte>> taskGet_VT = _vT_UrlGet.GetRequest(url, cancellationToken);
                Task<ReadOnlyMemory<byte>> taskPost_Uh = _uH_URLPost.PostRequest(url, cancellationToken);

                var vtTaskSafe = SafeAsync(taskGet_VT, "VirusTotal", _logger);
                var mdTaskSafe = SafeAsync(taskGet_MT, "MetaDefender", _logger);
                var uhTaskSafe = SafeAsync(taskPost_Uh, "URLhaus", _logger);

                await Task.WhenAll(vtTaskSafe, mdTaskSafe, uhTaskSafe).ConfigureAwait(false);

                ReadOnlyMemory<byte> result_MT = await mdTaskSafe;
                ReadOnlyMemory<byte> result_VT = await vtTaskSafe;
                ReadOnlyMemory<byte> result_UH = await uhTaskSafe;

                Task<ParsedMetaDefenderUrlData> parsed_MT = _parsedMetaDefender.ParsedMethod(result_MT, cancellationToken);
                Task<ParsedVirusTotalUrlData> parsed_VT = _parsedVirusTotalURL.ParsedMethod(result_VT, cancellationToken);
                Task<ParsedUrlhausUrlData> parsed_UH = _parsedURLHausURL.ParsedMethod(result_UH, cancellationToken);

                var mtParseSafe = SafeAsync(parsed_MT, "MetaDefender Parsing", _logger);
                var vtParseSafe = SafeAsync(parsed_VT, "VirusTotal Parsing", _logger);
                var uhParseSafe = SafeAsync(parsed_UH, "URLhaus Parsing", _logger);

                await Task.WhenAll(mtParseSafe, vtParseSafe, uhParseSafe).ConfigureAwait(false);

                ParsedMetaDefenderUrlData resultparse_MT = await mtParseSafe;
                ParsedVirusTotalUrlData resultparsed_VT = await vtParseSafe;
                ParsedUrlhausUrlData resultparsed_UH = await uhParseSafe;

                //SaveBD - параллельное сохранение в дочерние таблицы источников
                Task<long?> taskedMtSave = _insertMetadefender.InsertMethod(resultparse_MT, cts.Token);
                Task<long?> taskedVtSave = _insertVirusTotalRequestURL.InsertMethod(resultparsed_VT, cts.Token);
                Task<long?> taskedUhSave = _insertRequestURLHausUrl.InsertMethod(resultparsed_UH, cts.Token);

                var mtSaveSafe = SafeAsync(taskedMtSave, "MetaDefender Save", _logger);
                var vtSaveSafe = SafeAsync(taskedVtSave, "VirusTotal Save", _logger);
                var uhSaveSafe = SafeAsync(taskedUhSave, "URLhaus Save", _logger);

                await Task.WhenAll(mtSaveSafe, vtSaveSafe, uhSaveSafe).ConfigureAwait(false);

                long? mtSaveResult = await mtSaveSafe;
                long? vtSaveResult = await vtSaveSafe;
                long? uhSaveResult = await uhSaveSafe;

                long? urlGeneralId = await _insertUrlGeneral.MethodSaveControler(
                    url,
                    vtSaveResult ?? 0,
                    mtSaveResult ?? 0,
                    uhSaveResult ?? 0,
                    cts.Token).ConfigureAwait(false);

                bool exec = await _saveMain.SaveMethod("url", url, urlGeneralId ?? 0, 0, 0, cts.Token).ConfigureAwait(false);
                if (exec)
                    _logger.LogInformation("Данные URL успешно добавлены");

                allUrlSources = new AllUrlSources
                {
                    _parsedMetaDefenderUrlData = resultparse_MT,
                    _parsedVirusTotalUrlData = resultparsed_VT,
                    _parsedUrlhausUrlData = resultparsed_UH
                };
                return allUrlSources;
            }
            catch (Exception ex)
            {
                _logger.LogError("An error occurred while checking the url: {URL}", url);
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new AllUrlSources();
            }
        }
    }
}
