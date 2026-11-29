
package gov.example.forensics.model;

import java.time.Instant;
import java.util.List;

public class VerificationReport {

    private String fileName;
    private String sha256;
    private String overallAssessment;
    private double forensicRiskScore;
    private double evidenceCoverage;
    private String interpretation;
    private Instant analyzedAt;
    private List<AnalysisResult> analyses;
    
    private String aiGenerationAssessment;
    private String provenanceTrustStatus;
    private String finalInterpretation;
    
    public VerificationReport(
            String fileName,
            String sha256,
            String overallAssessment,
            double forensicRiskScore,
            double evidenceCoverage,
            String interpretation,
            Instant analyzedAt,
            List<AnalysisResult> analyses,
            String aiGenerationAssessment,
            String provenanceTrustStatus,
            String finalInterpretation) {

        this.fileName = fileName;
        this.sha256 = sha256;
        this.overallAssessment = overallAssessment;
        this.forensicRiskScore = forensicRiskScore;
        this.evidenceCoverage = evidenceCoverage;
        this.interpretation = interpretation;
        this.analyzedAt = analyzedAt;
        this.analyses = analyses;
        this.aiGenerationAssessment=aiGenerationAssessment;
        this.provenanceTrustStatus=provenanceTrustStatus;
        this.finalInterpretation=finalInterpretation;
    }

    public String getFileName() {
        return fileName;
    }

    public String getSha256() {
        return sha256;
    }

    public String getOverallAssessment() {
        return overallAssessment;
    }

    public double getForensicRiskScore() {
        return forensicRiskScore;
    }

    public double getEvidenceCoverage() {
        return evidenceCoverage;
    }

    public String getInterpretation() {
        return interpretation;
    }

    public Instant getAnalyzedAt() {
        return analyzedAt;
    }

    public String getAiGenerationAssessment() {
		return aiGenerationAssessment;
	}

	public String getProvenanceTrustStatus() {
		return provenanceTrustStatus;
	}

	public String getFinalInterpretation() {
		return finalInterpretation;
	}

	public List<AnalysisResult> getAnalyses() {
        return analyses;
    }
    
}
