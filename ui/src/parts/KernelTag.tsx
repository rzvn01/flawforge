import { kernelMarkNames, type KernelMark } from '@/kernels'

/** Beside a kernel package: whether it is the kernel that the host runs. Nothing for other packages. */
export const KernelTag = ({ mark }: { mark?: KernelMark }) => (mark ? <small data-kernel={mark} className="ml-1.5 text-xs text-muted">({kernelMarkNames[mark]})</small> : null)
