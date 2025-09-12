"use client"

import { Link } from "react-router-dom"
import { Logo } from "@/components/logo"
import { ThemeToggle } from "@/components/theme-toggle"
import { Button } from "@/components/ui/button"

export function Header() {
  return (
    <header className="fixed top-0 left-0 right-0 z-50 bg-background/80 backdrop-blur-lg border-b border-border/50">
      <div className="container mx-auto px-6 h-16 flex items-center justify-between">
        <Logo size="md" />
        
        <nav className="hidden md:flex items-center gap-8">
          <a href="#features" className="text-foreground/80 hover:text-tech-accent transition-colors">
            Features
          </a>
          <a href="#capabilities" className="text-foreground/80 hover:text-tech-accent transition-colors">
            Capabilities
          </a>
          <a href="#security" className="text-foreground/80 hover:text-tech-accent transition-colors">
            Security
          </a>
          <a href="#contact" className="text-foreground/80 hover:text-tech-accent transition-colors">
            Contact
          </a>
        </nav>

        <div className="flex items-center gap-4">
          <ThemeToggle />
          <Link to="/dashboard">
            <Button variant="outline" className="hidden sm:inline-flex">
              Dashboard
            </Button>
          </Link>
          <Button variant="outline" className="hidden sm:inline-flex">
            Request Demo
          </Button>
          <Button className="bg-gradient-to-r from-tech-accent to-cyber-glow text-white border-0 hover:scale-105 transition-transform duration-200">
            Get Started
          </Button>
        </div>
      </div>
    </header>
  )
}