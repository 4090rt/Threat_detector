using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;

namespace Threat_detector.ControllersProgram.CheckSaveControler
{
    public class SaveURL
    {
        private readonly ILogger<SaveURL> _logger;
        private readonly InsertUrlGeneral _insertURLGeneral;

        public SaveURL(ILogger<SaveURL> logger, InsertUrlGeneral insertURLGeneral)
        {
            _logger = logger;
            _insertURLGeneral = insertURLGeneral;
        }

        public async Task<long?> MethodSaveControler(string URLName, long? idV, long? idM, long? idU, CancellationToken cancellation)
        {
            try
            {
                if (string.IsNullOrEmpty(URLName) && idV == 0 && idM == 0 && idU == 0)
                {
                    _logger.LogWarning("Invalid domain data provided.");
                    return 0;
                }

                long? result = await _insertURLGeneral.MethodSaveControler(URLName, idV ?? 0, idM ?? 0, idU ?? 0, cancellation).ConfigureAwait(false);
                long? exec = result > 0 ? result : 0;
                if (exec == 0)
                {
                    return 0;
                }
                return exec;
            }
            catch (TaskCanceledException ex) when (cancellation.IsCancellationRequested)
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
