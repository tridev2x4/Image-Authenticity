
package gov.example.forensics.model;

import java.util.List;
import java.util.Map;

public class AnalysisResult {

    private String analyzer;
    private String status;
    private double riskScore;
    private List<String> findings;
    private Map<String, Object> details;

    public AnalysisResult(
            String analyzer,
            String status,
            double riskScore,
            List<String> findings,
            Map<String, Object> details) {

        this.analyzer = analyzer;
        this.status = status;
        this.riskScore = riskScore;
        this.findings = findings;
        this.details = details;
    }

	public String getAnalyzer() {
		return analyzer;
	}

	public void setAnalyzer(String analyzer) {
		this.analyzer = analyzer;
	}

	public String getStatus() {
		return status;
	}

	public void setStatus(String status) {
		this.status = status;
	}

	public double getRiskScore() {
		return riskScore;
	}

	public void setRiskScore(double riskScore) {
		this.riskScore = riskScore;
	}

	public List<String> getFindings() {
		return findings;
	}

	public void setFindings(List<String> findings) {
		this.findings = findings;
	}

	public Map<String, Object> getDetails() {
		return details;
	}

	public void setDetails(Map<String, Object> details) {
		this.details = details;
	}

 
    
    
    
}
