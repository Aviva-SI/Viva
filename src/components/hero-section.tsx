"use client"

import { motion } from "framer-motion"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Shield, Zap, Bot, Target, Brain, Lock } from "lucide-react"

export function HeroSection() {
  const stats = [
    { icon: Shield, label: "Autonomous Defense", value: "24/7" },
    { icon: Target, label: "Attack Detection", value: ">90%" },
    { icon: Zap, label: "Response Time", value: "<5min" },
  ]

  const floatingIcons = [
    { icon: Shield, delay: 0, x: 100, y: 50 },
    { icon: Bot, delay: 0.5, x: -80, y: 80 },
    { icon: Brain, delay: 1, x: 120, y: -60 },
    { icon: Lock, delay: 1.5, x: -100, y: -40 },
  ]

  return (
    <section className="relative min-h-screen flex items-center justify-center overflow-hidden">
      {/* Background with theme-aware gradient */}
      <div className="absolute inset-0 hero-gradient-light dark:hero-gradient-dark" />
      <div className="absolute inset-0 tech-grid opacity-30" />
      
      {/* Floating icons */}
      {floatingIcons.map(({ icon: Icon, delay, x, y }, index) => (
        <motion.div
          key={index}
          initial={{ opacity: 0, x: 0, y: 0 }}
          animate={{ 
            opacity: [0.3, 0.6, 0.3],
            x: [0, x, 0],
            y: [0, y, 0]
          }}
          transition={{
            duration: 6,
            delay,
            repeat: Infinity,
            ease: "easeInOut"
          }}
          className="absolute text-tech-accent/30"
        >
          <Icon className="w-16 h-16 neural-pulse" />
        </motion.div>
      ))}

      <div className="container mx-auto px-6 relative z-10">
        <div className="text-center max-w-5xl mx-auto">
          {/* Main headline */}
          <motion.div
            initial={{ opacity: 0, y: 30 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8 }}
            className="mb-8"
          >
            <h1 className="text-5xl md:text-7xl font-bold mb-6 leading-tight">
              <span className="gradient-text cyber-text-glow">
                Super-Intelligent
              </span>
              <br />
              <span className="text-foreground">
                Defenses Against
              </span>
              <br />
              <span className="gradient-text cyber-text-glow">
                Autonomous Attacks
              </span>
            </h1>
          </motion.div>

          {/* Tagline */}
          <motion.p
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.2 }}
            className="text-xl md:text-2xl text-muted-foreground mb-8 max-w-3xl mx-auto"
          >
            Super-Intelligent Agents for Super-resilient Defenses
          </motion.p>

          <motion.p
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.4 }}
            className="text-lg text-muted-foreground mb-12 max-w-4xl mx-auto"
          >
            Viva delivers continuous, autonomous, and super-intelligent protection against 
            adversarial AI and LLM-driven multi-stage attacks. Stay ahead of emerging threats 
            with our recursive self-improving defense system.
          </motion.p>

          {/* CTA Buttons */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.6 }}
            className="flex flex-col sm:flex-row gap-4 justify-center mb-16"
          >
            <Button size="lg" className="bg-gradient-to-r from-tech-accent to-cyber-glow text-white border-0 hover:scale-105 transition-transform duration-200 cyber-glow text-lg px-8 py-6">
              Start Free Trial
            </Button>
            <Button size="lg" variant="outline" className="text-lg px-8 py-6 border-tech-accent text-tech-accent hover:bg-tech-accent hover:text-white">
              Watch Demo
            </Button>
          </motion.div>

          {/* Stats */}
          <motion.div
            initial={{ opacity: 0, y: 30 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.8 }}
            className="grid grid-cols-1 md:grid-cols-3 gap-6 max-w-3xl mx-auto"
          >
            {stats.map(({ icon: Icon, label, value }, index) => (
              <Card key={index} className="p-6 bg-card/50 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300">
                <div className="flex items-center gap-4">
                  <div className="p-3 rounded-full bg-tech-accent/10">
                    <Icon className="w-6 h-6 text-tech-accent" />
                  </div>
                  <div className="text-left">
                    <div className="text-2xl font-bold gradient-text">{value}</div>
                    <div className="text-sm text-muted-foreground">{label}</div>
                  </div>
                </div>
              </Card>
            ))}
          </motion.div>
        </div>
      </div>
    </section>
  )
}