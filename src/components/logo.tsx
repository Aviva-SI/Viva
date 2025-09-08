import { Shield, Zap } from "lucide-react"

interface LogoProps {
  className?: string
  showText?: boolean
  size?: "sm" | "md" | "lg"
}

export function Logo({ className = "", showText = true, size = "md" }: LogoProps) {
  const sizeClasses = {
    sm: "w-6 h-6",
    md: "w-8 h-8", 
    lg: "w-12 h-12"
  }

  const textSizeClasses = {
    sm: "text-lg",
    md: "text-xl",
    lg: "text-3xl"
  }

  return (
    <div className={`flex items-center gap-3 ${className}`}>
      <div className="relative">
        <Shield className={`${sizeClasses[size]} text-tech-accent`} />
        <Zap className={`absolute inset-0 ${sizeClasses[size]} text-cyber-glow animate-pulse`} />
      </div>
      {showText && (
        <div className="flex flex-col">
          <span className={`font-bold ${textSizeClasses[size]} gradient-text leading-tight`}>
            Aviva
          </span>
          <span className={`font-semibold ${size === 'sm' ? 'text-xs' : size === 'md' ? 'text-sm' : 'text-base'} text-muted-foreground leading-tight`}>
            Viva
          </span>
        </div>
      )}
    </div>
  )
}