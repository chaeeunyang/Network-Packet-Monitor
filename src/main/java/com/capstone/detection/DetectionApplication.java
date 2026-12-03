package com.capstone.detection;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class DetectionApplication {

    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(DetectionApplication.class);
        if (isCliTask(args)) {
            app.setWebApplicationType(WebApplicationType.NONE);
            System.exit(SpringApplication.exit(app.run(args)));
        } else {
            app.run(args);
        }
    }

    private static boolean isCliTask(String[] args) {
        for (String arg : args) {
            if (arg.startsWith("--train")
                    || arg.startsWith("--check-compat")
                    || arg.startsWith("--generate-sample")) {
                return true;
            }
        }
        return false;
    }
}
