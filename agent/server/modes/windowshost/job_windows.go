package windowshost

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	gliderssh "github.com/gliderlabs/ssh"
	"golang.org/x/sys/windows"
)

// Every command starts suspended, joins its job, and only then executes. This
// prevents a fast child from escaping between CreateProcess and job assignment.
type processJob struct {
	mu      sync.Mutex
	job     windows.Handle
	process windows.Handle
}

func startInJob(cmd *exec.Cmd, pty *gliderssh.Pty) (_ *processJob, err error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	p := &processJob{job: job}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return nil, err
	}
	if pty != nil {
		err = pty.Start(cmd)
	} else {
		err = cmd.Start()
	}
	if err != nil {
		return nil, err
	}
	p.process, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, err
	}
	if err = windows.AssignProcessToJobObject(job, p.process); err != nil {
		_ = windows.TerminateProcess(p.process, 1)
		return nil, fmt.Errorf("assign session process to job: %w", err)
	}
	if err = resumeInitialThread(uint32(cmd.Process.Pid)); err != nil {
		_ = p.kill(1)
		return nil, err
	}
	return p, nil
}

// The ConPTY dependency closes the initial thread handle after creation. Its
// suspended process has not executed user code; recover that thread to resume
// only after the job is in place, using documented Toolhelp APIs.
func resumeInitialThread(pid uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, openErr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if openErr != nil {
			return openErr
		}
		previous, resumeErr := windows.ResumeThread(thread)
		_ = windows.CloseHandle(thread)
		if resumeErr != nil {
			return resumeErr
		}
		if previous > 0 {
			return nil
		}
	}
	return errors.New("suspended session thread not found")
}

func (p *processJob) wait() (int, error) {
	if _, err := windows.WaitForSingleObject(p.process, windows.INFINITE); err != nil {
		return 1, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.process, &code); err != nil {
		return 1, err
	}
	return int(code), nil
}

func (p *processJob) kill(code uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job == 0 {
		return nil
	}
	return windows.TerminateJobObject(p.job, code)
}

func (p *processJob) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job != 0 {
		_ = windows.CloseHandle(p.job)
		p.job = 0
	}
	if p.process != 0 {
		_ = windows.CloseHandle(p.process)
		p.process = 0
	}
}
