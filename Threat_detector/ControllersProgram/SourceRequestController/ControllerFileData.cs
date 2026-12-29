using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.DataBase.SelectRequest.SelectFiles;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.DatamModel.DbTablesDataModel.Generals;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ControllersProgram.SourceRequestController
{
    public class ControllerFileData
    {
        private readonly ILogger<ControllerFileData> _logger;

        private readonly SelectFileM _selectFileM;
        private readonly SelectFileU _selectFileU;  
        private readonly SelectFileV _selectFileV;
        private readonly SelectFiles _selectFiles;

        public ControllerFileData(ILogger<ControllerFileData> logger, SelectFileM selectFileM, SelectFileU selectFileU,
        SelectFileV selectFileV, SelectFiles selectFiles)
        {
            _logger = logger;

            _selectFileM = selectFileM;
            _selectFileU = selectFileU;
            _selectFileV = selectFileV;
            _selectFiles = selectFiles;
        }

        public async Task<(ParsedVirusTotalFileData a, ParsedUrlhausFileData b, ParsedMetaDefenderFileData c)> MappMethod(string Filename, CancellationToken cancellationToken)
        {
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            ParsedVirusTotalFileData parsedVirusTotalFileData = null;
            ParsedUrlhausFileData parsedUrlhausFileData = null;
            ParsedMetaDefenderFileData parsedMetaDefenderFileData = null;
            try
            { 
                if (string.IsNullOrEmpty(Filename))
                    return (new ParsedVirusTotalFileData(), new ParsedUrlhausFileData(), new ParsedMetaDefenderFileData());

                FileData fileData = await _selectFiles.SelectMethod(Filename, cancellationToken).ConfigureAwait(false);

                if (fileData.FileName != null && fileData.DateATC != null || fileData.FileName != string.Empty && fileData.DateATC != string.Empty)
                {
                    parsedMetaDefenderFileData = await _selectFileM.SelectMethod(fileData.MetaDefenderID, cts.Token).ConfigureAwait(false);
                    parsedVirusTotalFileData = await _selectFileV.SelectMethod(fileData.VirusTotalID, cts.Token).ConfigureAwait(false);
                    parsedUrlhausFileData = await _selectFileU.SelectMethod(fileData.URLHausID, cts.Token).ConfigureAwait(false);

                    return (, parsedVirusTotalFileData, parsedMetaDefenderFileData, parsedUrlhausFileData);
                }
                else
                {
                    _logger.LogError($"Нет информации о File");
                    return (new ParsedVirusTotalFileData(), new ParsedUrlhausFileData(), new ParsedMetaDefenderFileData());
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return (new ParsedVirusTotalFileData(), new ParsedUrlhausFileData(), new ParsedMetaDefenderFileData());
            }
        }
    }
}
