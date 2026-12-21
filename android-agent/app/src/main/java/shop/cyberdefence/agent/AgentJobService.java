package shop.cyberdefence.agent;

import android.app.job.JobParameters;
import android.app.job.JobService;
import java.util.concurrent.atomic.AtomicBoolean;

public class AgentJobService extends JobService {
    private volatile AtomicBoolean activeJob;
    private volatile Thread workerThread;

    @Override public boolean onStartJob(JobParameters params) {
        AtomicBoolean active = new AtomicBoolean(true);
        activeJob = active;
        Thread worker = new Thread(() -> {
            try {
                if (active.get()) SecurityWorker.run(getApplicationContext());
            } finally {
                if (active.compareAndSet(true, false)) {
                    jobFinished(params, false);
                }
            }
        }, "CyberDefence-Android-Posture");
        workerThread = worker;
        worker.start();
        return true;
    }

    @Override public boolean onStopJob(JobParameters params) {
        AtomicBoolean active = activeJob;
        if (active != null) active.set(false);
        Thread worker = workerThread;
        if (worker != null) worker.interrupt();
        // Ask Android to retry the periodic check when constraints permit.
        return true;
    }
}
