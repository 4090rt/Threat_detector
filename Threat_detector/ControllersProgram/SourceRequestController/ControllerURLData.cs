using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.DataBase.SelectRequest.SelectURLs;
using Threat_detector.DatamModel.DbTablesDataModel.Generals;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ControllersProgram.SourceRequestController
{
    public class ControllerUrlData
    {
        private readonly ILogger<ControllerUrlData> _logger;
        private readonly SelectURLV _selectUrlV;
        private readonly SelectURLM _selectUrlM;
        private readonly SelectURLU _selectUrlU;
        private readonly SelectURLs _selectUrls;

        public ControllerUrlData(ILogger<ControllerUrlData> logger,
            SelectURLV selectUrlV,
            SelectURLM selectUrlM,
            SelectURLU selectUrlU,
            SelectURLs selectUrls)
        {
            _logger = logger;
            _selectUrlV = selectUrlV;
            _selectUrlM = selectUrlM;
            _selectUrlU = selectUrlU;
            _selectUrls = selectUrls;
        }

        public async Task<(ParsedVirusTotalUrlData a, ParsedMetaDefenderUrlData b, ParsedUrlhausUrlData c)> MappMethod(string url, CancellationToken cancellationToken)
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            ParsedVirusTotalUrlData parsedVirusTotalData = new ParsedVirusTotalUrlData();
            ParsedMetaDefenderUrlData parsedMetaDefenderData = new ParsedMetaDefenderUrlData();
            ParsedUrlhausUrlData parsedUrlhausData = new ParsedUrlhausUrlData();
            try
            {
                if (string.IsNullOrEmpty(url))
                    return (new ParsedVirusTotalUrlData(), new ParsedMetaDefenderUrlData(), new ParsedUrlhausUrlData());

                UrlData urlData = await _selectUrls.SelectMethod(url, cts.Token).ConfigureAwait(false);

                if (urlData.UrlName != null && urlData.DateATC != null && urlData.UrlName != string.Empty && urlData.DateATC != string.Empty)
                {
                    parsedVirusTotalData = await _selectUrlV.SelectMethod(urlData.VirusTotalID, cts.Token).ConfigureAwait(false) ?? new ParsedVirusTotalUrlData();
                    parsedMetaDefenderData = await _selectUrlM.SelectMethod(urlData.MetaDefenderID, cts.Token).ConfigureAwait(false) ?? new ParsedMetaDefenderUrlData();
                    parsedUrlhausData = await _selectUrlU.SelectMethod(urlData.URLHausID, cts.Token).ConfigureAwait(false) ?? new ParsedUrlhausUrlData();

                    return (parsedVirusTotalData, parsedMetaDefenderData, parsedUrlhausData);
                }
                else
                {
                    _logger.LogError($"Нет информации о URL");
                    return (new ParsedVirusTotalUrlData(), new ParsedMetaDefenderUrlData(), new ParsedUrlhausUrlData());
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return (new ParsedVirusTotalUrlData(), new ParsedMetaDefenderUrlData(), new ParsedUrlhausUrlData());
            }
        }
    }
}
