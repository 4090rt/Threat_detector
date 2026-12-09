using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.SelectRequest.SelectDomains;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.DataBase.SelectRequest.SelectVirusTotalDomainTables;
using Threat_detector.DatamModel.DbTablesDataModel.Generals;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ControllersProgram.DomainRequestData
{
    public class ControllerDomainData
    {
        private readonly ILogger<ControllerDomainData> _logger;
        private readonly SelectDomainM _selectDomainM;
        private readonly SelectDomainU _selectDomainU;
        private readonly SelectDomainV _selectDomainsV;
        private readonly SelectDomains _selectDomains;

        public async Task<(ParsedDomainData a, ParsedMetaDefenderData b, ParsedUrlhausData c)> MappMethod(string domain, CancellationToken cancellationToken)
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            ParsedDomainData parsedDomainData = new ParsedDomainData();
            ParsedMetaDefenderData parsedMetaDefenderData = new ParsedMetaDefenderData();
            ParsedUrlhausData parsedUrlhausData = new ParsedUrlhausData();
            try
            {
                if (string.IsNullOrEmpty(domain))
                    return (new ParsedDomainData(),new ParsedMetaDefenderData(), new ParsedUrlhausData());

                DomainData domainData = await _selectDomains.SelectMethod(domain, cts.Token).ConfigureAwait(false);

                if (domainData.DomainName != null && domainData.DateATC != null && domainData.DomainName != string.Empty && domainData.DateATC != string.Empty)
                {
                    parsedDomainData = await _selectDomainsV.SelectMethod(domainData.VirusTotalID, cts.Token).ConfigureAwait(false) ?? new ParsedDomainData();
                    parsedMetaDefenderData = await _selectDomainM.SelectMethod(domainData.MetaDefenderID, cts.Token).ConfigureAwait(false) ?? new ParsedMetaDefenderData();
                    parsedUrlhausData = await _selectDomainU.SelectMethod(domainData.URLHausID, cts.Token).ConfigureAwait(false) ?? new ParsedUrlhausData();

                    return (parsedDomainData, parsedMetaDefenderData, parsedUrlhausData);
                }
                else
                {
                    _logger.LogError($"Нет информации о прокси");
                    return (new ParsedDomainData(), new ParsedMetaDefenderData(), new ParsedUrlhausData());
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return (new ParsedDomainData(), new ParsedMetaDefenderData(), new ParsedUrlhausData());
            }
        }
    }
}
