"use client"

import { motion } from "framer-motion"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { ArrowRight, Mail, Calendar, MessageSquare } from "lucide-react"

export function CTASection() {
  return (
    <section id="contact" className="py-24 relative overflow-hidden">
      {/* Background effects */}
      <div className="absolute inset-0 hero-gradient-light dark:hero-gradient-dark opacity-50" />
      <div className="absolute inset-0 tech-grid opacity-20" />
      
      <div className="container mx-auto px-6 relative">
        <motion.div
          initial={{ opacity: 0, y: 30 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          viewport={{ once: true }}
          className="text-center mb-16"
        >
          <h2 className="text-4xl md:text-5xl font-bold mb-6">
            Ready to Deploy <span className="gradient-text">Super-Intelligence?</span>
          </h2>
          <p className="text-xl text-muted-foreground max-w-3xl mx-auto">
            Join forward-thinking organizations already protecting their digital assets 
            with Viva's autonomous defense platform.
          </p>
        </motion.div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 max-w-6xl mx-auto">
          {/* Left side - Main CTA */}
          <motion.div
            initial={{ opacity: 0, x: -30 }}
            whileInView={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.8 }}
            viewport={{ once: true }}
          >
            <Card className="p-8 bg-card/80 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300">
              <h3 className="text-2xl font-bold mb-4">
                Start Your Free Trial
              </h3>
              <p className="text-muted-foreground mb-6">
                Experience Viva's autonomous defense capabilities with a 30-day free trial. 
                No credit card required.
              </p>
              
              <div className="space-y-4 mb-6">
                <div className="flex items-center gap-3">
                  <div className="w-6 h-6 rounded-full bg-tech-accent/20 flex items-center justify-center">
                    <ArrowRight className="w-3 h-3 text-tech-accent" />
                  </div>
                  <span className="text-sm">Deploy in under 10 minutes</span>
                </div>
                <div className="flex items-center gap-3">
                  <div className="w-6 h-6 rounded-full bg-tech-accent/20 flex items-center justify-center">
                    <ArrowRight className="w-3 h-3 text-tech-accent" />
                  </div>
                  <span className="text-sm">Immediate threat detection</span>
                </div>
                <div className="flex items-center gap-3">
                  <div className="w-6 h-6 rounded-full bg-tech-accent/20 flex items-center justify-center">
                    <ArrowRight className="w-3 h-3 text-tech-accent" />
                  </div>
                  <span className="text-sm">24/7 expert support included</span>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row gap-3">
                <Input 
                  placeholder="Enter your work email" 
                  className="flex-1"
                />
                <Button className="bg-gradient-to-r from-tech-accent to-cyber-glow text-white border-0 hover:scale-105 transition-transform duration-200">
                  Start Free Trial
                </Button>
              </div>
            </Card>
          </motion.div>

          {/* Right side - Contact options */}
          <motion.div
            initial={{ opacity: 0, x: 30 }}
            whileInView={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.8 }}
            viewport={{ once: true }}
            className="space-y-6"
          >
            <Card className="p-6 bg-card/60 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group cursor-pointer">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-tech-accent/10 flex items-center justify-center group-hover:scale-110 transition-transform duration-300">
                  <Calendar className="w-6 h-6 text-tech-accent" />
                </div>
                <div>
                  <h4 className="text-lg font-semibold mb-1 group-hover:text-tech-accent transition-colors">
                    Schedule a Demo
                  </h4>
                  <p className="text-sm text-muted-foreground">
                    See Viva in action with a personalized demonstration
                  </p>
                </div>
              </div>
            </Card>

            <Card className="p-6 bg-card/60 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group cursor-pointer">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-cyber-glow/10 flex items-center justify-center group-hover:scale-110 transition-transform duration-300">
                  <MessageSquare className="w-6 h-6 text-cyber-glow" />
                </div>
                <div>
                  <h4 className="text-lg font-semibold mb-1 group-hover:text-cyber-glow transition-colors">
                    Talk to Sales
                  </h4>
                  <p className="text-sm text-muted-foreground">
                    Discuss enterprise pricing and custom deployment options
                  </p>
                </div>
              </div>
            </Card>

            <Card className="p-6 bg-card/60 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group cursor-pointer">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-neural-network/10 flex items-center justify-center group-hover:scale-110 transition-transform duration-300">
                  <Mail className="w-6 h-6 text-neural-network" />
                </div>
                <div>
                  <h4 className="text-lg font-semibold mb-1 group-hover:text-neural-network transition-colors">
                    Contact Support
                  </h4>
                  <p className="text-sm text-muted-foreground">
                    Get technical assistance and expert guidance
                  </p>
                </div>
              </div>
            </Card>
          </motion.div>
        </div>
      </div>
    </section>
  )
}