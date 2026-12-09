using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Intrinsics.Arm;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.InsertRequests.InsertMainTable;

namespace Threat_detector.ControllersProgram.MainTableSave
{
    public class SaveMain
    {
        private readonly ILogger<SaveMain> _logger;
        private readonly InsertMain _insertMain;

        public SaveMain(ILogger<SaveMain> logger, InsertMain insertMain)
        {
            _logger = logger;
            _insertMain = insertMain;
        }

        public async Task<bool> SaveMethod(string operationname, string objectvalue, long? idDomain, long? idUrl, long? idFile, CancellationToken cancellationToken)
        {
            try
            {
                if (string.IsNullOrEmpty(operationname) && string.IsNullOrEmpty(objectvalue) && idDomain == 0 && idUrl == 0 && idFile == 0)
                {
                    _logger.LogWarning("Invalid domain data provided.");
                    return false;
                }

                bool exec = await _insertMain.InsertMethod(operationname, objectvalue, idDomain, idUrl, idFile, cancellationToken).ConfigureAwait(false);
                if (exec)
                {
                    return true;
                }
                return false;
            }
            catch (TaskCanceledException ex) when (cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning("Operation was canceled.");
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
        }
    }
}
