using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.VirusTotal
{
    /// <summary>
    /// Секция VirusTotal_Url_CheckAnalysis из appSettings.json — настройки проверки анализа файла.
    /// Поле в JSON называется "analysis".
    /// </summary>
    public class VirusTotalUrlCheckAnalysis
    {
        [JsonPropertyName("analysis")]
        public string Analysis { get; set; } = string.Empty;

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
