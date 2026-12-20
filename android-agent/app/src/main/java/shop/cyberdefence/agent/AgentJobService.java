package shop.cyberdefence.agent;

import android.app.job.JobParameters;
import android.app.job.JobService;

public class AgentJobService extends JobService {
    @Override public boolean onStartJob(JobParameters params) {
        new Thread(() -> {
            SecurityWorker.run(getApplicationContext());
            jobFinished(params, false);
        }).start();
        return true;
    }
    @Override public boolean onStopJob(JobParameters params) { return true; }
}
