using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.ControllersProgram.StartDomainCheck;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ControllersProgram.DomainCheckSaveControler
{
    public class SaveDomain
    {
        private readonly ILogger<SaveDomain> _logger;
        private readonly InsertDomainGeneral _insertDomainGeneral;

        public SaveDomain(ILogger<SaveDomain> logger, InsertDomainGeneral insertDomainGeneral)
        {
            _logger = logger;
            _insertDomainGeneral = insertDomainGeneral;
        }

        public async Task<long?> MethodSaveControler(string DomainName, long? idV, long? idM, long? idU, CancellationToken cancellation)
        {
            try
            {
                if (string.IsNullOrEmpty(DomainName) && idV == 0 && idM == 0 && idU == 0)
                {
                    _logger.LogWarning("Invalid domain data provided.");
                    return 0;
                }

                long? result = await _insertDomainGeneral.InsertMethod(DomainName, idV ?? 0, idM ?? 0, idU ?? 0, cancellation).ConfigureAwait(false);
                long? exec = result > 0 ? result : 0;
                if (exec == 0)
                {
                    return 0;
                }
                return exec;
            }
            catch(TaskCanceledException ex) when(cancellation.IsCancellationRequested)
            {
                _logger.LogWarning("Operation was canceled.");
                return 0;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return 0;
            }
        }
    }
}
