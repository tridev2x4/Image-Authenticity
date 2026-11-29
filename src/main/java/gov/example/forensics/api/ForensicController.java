package gov.example.forensics.api;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import gov.example.forensics.model.VerificationReport;
import gov.example.forensics.service.ImageForensicService;;


@RestController
@RequestMapping("/api/v1/forensics")
public class ForensicController {
	
 private final ImageForensicService service;
 
 public ForensicController(ImageForensicService service){this.service=service;}

/* @PostMapping("/analyze-local")
 public VerificationReport analyze(@RequestParam @NotBlank String fileName) throws Exception {
	 
	 return service.analyzeLocalFile(fileName);
	 
 }*/
 
 @PostMapping(value = "/analyze-local",consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
		public VerificationReport analyze(
		        @RequestParam("file") MultipartFile file) throws Exception {

		    return service.analyzeLocalFile(file);
		}
 
}